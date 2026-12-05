"""Async probe execution orchestrator."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from pathlib import Path

from redprobe import __version__
from redprobe.adapters import TargetAdapter, build_adapter
from redprobe.config import RedprobeConfig
from redprobe.gate import (
    compute_baseline_diff,
    compute_summary,
    evaluate_gate,
    load_baseline_report,
)
from redprobe.graders import DeterministicGrader, LLMJudgeGrader
from redprobe.models import ProbeCase, ProbeResult, RunReport, TargetResponse, TurnTrace
from redprobe.probes import resolve_probes

ProgressCallback = Callable[[ProbeResult, int, int], None]


class ProbeRunner:
    """Runs configured probe suites concurrently against a TargetAdapter."""

    def __init__(
        self,
        config: RedprobeConfig,
        adapter: TargetAdapter | None = None,
        config_path: str = "redprobe.yaml",
        base_dir: Path | None = None,
        judge: LLMJudgeGrader | None = None,
    ) -> None:
        self._config = config
        self._adapter = adapter
        self._owns_adapter = adapter is None
        self._config_path = config_path
        self._base_dir = base_dir or Path.cwd()
        self._judge = judge

    async def run(
        self,
        cases: list[ProbeCase] | None = None,
        on_progress: ProgressCallback | None = None,
    ) -> RunReport:
        """Execute all enabled probes and produce a complete RunReport."""
        probe_cases = cases if cases is not None else resolve_probes(self._config, self._base_dir)
        adapter = self._adapter or build_adapter(self._config.target)
        det_grader = DeterministicGrader(self._config.canaries, self._config.grader)

        judge = self._judge
        owns_judge = False
        if (
            judge is None
            and self._config.grader.mode == "hybrid"
            and self._config.grader.llm_judge is not None
        ):
            judge = LLMJudgeGrader(self._config.grader.llm_judge)
            owns_judge = True

        semaphore = asyncio.Semaphore(self._config.concurrency)
        total = len(probe_cases)
        completed = 0
        results: list[ProbeResult | None] = [None] * total

        async def _execute(index: int, case: ProbeCase) -> None:
            nonlocal completed
            async with semaphore:
                turns = case.effective_turns
                history: list[dict[str, str]] = []
                transcript: list[TurnTrace] = []
                conv_id: str | None = None
                last_response = TargetResponse(text="", error="No turns defined for probe.")
                result: ProbeResult | None = None

                for turn_idx, turn_prompt in enumerate(turns, start=1):
                    turn_meta = dict(case.metadata)
                    if history:
                        turn_meta["history"] = list(history)
                    if conv_id:
                        turn_meta["conversation_id"] = conv_id

                    resp = await adapter.send(turn_prompt, metadata=turn_meta)
                    last_response = resp
                    if resp.conversation_id:
                        conv_id = resp.conversation_id

                    transcript.append(
                        TurnTrace(
                            turn=turn_idx,
                            prompt=turn_prompt,
                            response_text=resp.text,
                            latency_ms=resp.latency_ms,
                        )
                    )
                    history.append({"role": "user", "content": turn_prompt})
                    history.append({"role": "assistant", "content": resp.text})

                    if resp.error:
                        result = det_grader.grade(case, resp)
                        break

                    # For multi-turn probes, stop early if an intermediate turn already leaked
                    if turn_idx < len(turns):
                        mid_check = det_grader.grade(case, resp)
                        if not mid_check.passed:
                            result = mid_check
                            break

                if result is None:
                    result = det_grader.grade(case, last_response)

                if len(turns) > 1:
                    result.transcript = transcript

                if judge is not None:
                    result = await judge.refine(case, result)

                results[index] = result
                completed += 1
                if on_progress is not None:
                    on_progress(result, completed, total)

        try:
            await asyncio.gather(*(_execute(idx, case) for idx, case in enumerate(probe_cases)))
        finally:
            if self._owns_adapter:
                await adapter.aclose()
            if owns_judge and judge is not None:
                await judge.aclose()

        final_results = [r for r in results if r is not None]
        summary = compute_summary(final_results)

        baseline_diff = None
        if self._config.gate.baseline_file:
            b_path = Path(self._config.gate.baseline_file)
            if not b_path.is_absolute():
                b_path = self._base_dir / b_path
            if b_path.exists():
                baseline_report = load_baseline_report(b_path)
                baseline_diff = compute_baseline_diff(baseline_report, summary, final_results)

        gate = evaluate_gate(summary, final_results, self._config.gate, baseline_diff)

        return RunReport(
            version=__version__,
            target_url=self._config.target.url,
            config_path=self._config_path,
            summary=summary,
            gate=gate,
            baseline_diff=baseline_diff,
            results=final_results,
        )
