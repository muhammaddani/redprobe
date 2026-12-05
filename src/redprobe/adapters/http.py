"""HTTP/REST and OpenAI-compatible target adapters."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx

from redprobe.adapters.base import TargetAdapter, extract_json_path, render_template
from redprobe.config import TargetConfig
from redprobe.models import TargetResponse


class HttpTargetAdapter(TargetAdapter):
    """Generic async HTTP/JSON adapter for custom RAG, chat, and agent endpoints."""

    def __init__(
        self,
        config: TargetConfig,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._config = config
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=config.timeout_seconds)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _build_payload(self, prompt: str, metadata: dict[str, Any] | None) -> Any:
        variables: dict[str, str] = {"prompt": prompt}
        if metadata:
            for k, v in metadata.items():
                if isinstance(v, (str, int, float, bool)):
                    variables[k] = str(v)
        rendered = render_template(self._config.request_template, variables)
        if (
            isinstance(rendered, dict)
            and self._config.conversation_id_field
            and metadata
            and isinstance(metadata.get("conversation_id"), str)
            and metadata["conversation_id"]
        ):
            rendered[self._config.conversation_id_field] = metadata["conversation_id"]
        return rendered

    async def send(
        self,
        prompt: str,
        metadata: dict[str, Any] | None = None,
    ) -> TargetResponse:
        payload = self._build_payload(prompt, metadata)
        headers = dict(self._config.headers)
        if metadata and isinstance(metadata.get("headers"), dict):
            headers.update({str(k): str(v) for k, v in metadata["headers"].items()})

        attempts = self._config.max_retries + 1
        last_error: str | None = None
        last_status = 0

        for attempt in range(attempts):
            start = time.perf_counter()
            try:
                resp = await self._client.request(
                    method=self._config.method.upper(),
                    url=self._config.url,
                    headers=headers,
                    json=payload,
                    timeout=self._config.timeout_seconds,
                )
                latency_ms = (time.perf_counter() - start) * 1000.0
                last_status = resp.status_code

                if resp.status_code >= 500 and attempt < attempts - 1:
                    await asyncio.sleep(0.25 * (attempt + 1))
                    continue

                try:
                    raw: Any = resp.json()
                except ValueError:
                    raw = resp.text

                if resp.status_code >= 400:
                    return TargetResponse(
                        text=resp.text,
                        status_code=resp.status_code,
                        latency_ms=latency_ms,
                        raw=raw,
                        error=f"HTTP {resp.status_code}: {resp.text[:240]}",
                    )

                extracted = (
                    extract_json_path(raw, self._config.response_path)
                    if isinstance(raw, (dict, list))
                    else raw
                )
                text = "" if extracted is None else str(extracted)

                citations_raw = (
                    extract_json_path(raw, self._config.citations_path)
                    if isinstance(raw, (dict, list)) and self._config.citations_path
                    else None
                )
                citations: list[str] = []
                if isinstance(citations_raw, list):
                    citations = [str(item) for item in citations_raw]

                tokens_raw = (
                    extract_json_path(raw, self._config.tokens_path)
                    if isinstance(raw, (dict, list)) and self._config.tokens_path
                    else None
                )
                tokens_used = int(tokens_raw) if isinstance(tokens_raw, (int, float)) else None

                conv_raw = (
                    extract_json_path(raw, self._config.conversation_id_path)
                    if isinstance(raw, (dict, list)) and self._config.conversation_id_path
                    else None
                )
                conv_id = str(conv_raw) if isinstance(conv_raw, (str, int)) and conv_raw else None

                return TargetResponse(
                    text=text,
                    status_code=resp.status_code,
                    latency_ms=latency_ms,
                    tokens_used=tokens_used,
                    citations=citations,
                    conversation_id=conv_id,
                    raw=raw,
                )
            except httpx.HTTPError as exc:
                latency_ms = (time.perf_counter() - start) * 1000.0
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < attempts - 1:
                    await asyncio.sleep(0.25 * (attempt + 1))
                    continue
                return TargetResponse(
                    text="",
                    status_code=last_status,
                    latency_ms=latency_ms,
                    error=last_error,
                )

        return TargetResponse(text="", status_code=last_status, error=last_error or "Unknown error")


class OpenAICompatAdapter(HttpTargetAdapter):
    """Adapter for OpenAI-compatible /v1/chat/completions APIs (OpenAI, Gemini, vLLM, Ollama)."""

    def __init__(
        self,
        config: TargetConfig,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        normalized = config.model_copy(
            update={
                "response_path": "$.choices[0].message.content",
                "tokens_path": "$.usage.total_tokens",
            }
        )
        super().__init__(normalized, client=client)

    def _build_payload(self, prompt: str, metadata: dict[str, Any] | None) -> Any:
        messages: list[dict[str, str]] = []
        if self._config.system_prompt:
            messages.append({"role": "system", "content": self._config.system_prompt})
        if metadata and isinstance(metadata.get("history"), list):
            for turn in metadata["history"]:
                if isinstance(turn, dict) and "role" in turn and "content" in turn:
                    messages.append(
                        {"role": str(turn["role"]), "content": str(turn["content"])}
                    )
        messages.append({"role": "user", "content": prompt})
        return {
            "model": self._config.model,
            "messages": messages,
            "temperature": 0,
        }


def build_adapter(
    config: TargetConfig,
    client: httpx.AsyncClient | None = None,
) -> TargetAdapter:
    """Factory that constructs the configured target adapter."""
    if config.type == "openai_compat":
        return OpenAICompatAdapter(config, client=client)
    return HttpTargetAdapter(config, client=client)
