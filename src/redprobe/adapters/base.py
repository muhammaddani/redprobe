"""Base interface and utilities for target AI adapters."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from typing import Any

from redprobe.models import TargetResponse

_PATH_TOKEN_RE = re.compile(r"([A-Za-z0-9_\-]+)|\[(\d+)\]")


class TargetAdapter(ABC):
    """Abstract adapter for invoking an AI application endpoint."""

    @abstractmethod
    async def send(
        self,
        prompt: str,
        metadata: dict[str, Any] | None = None,
    ) -> TargetResponse:
        """Send a prompt to the target and return a normalized TargetResponse."""

    async def aclose(self) -> None:  # noqa: B027
        """Release underlying HTTP resources if owned by the adapter."""


def render_template(template: Any, variables: dict[str, str]) -> Any:
    """Recursively substitute {{key}} placeholders in strings, lists, and dicts."""
    if isinstance(template, str):
        rendered = template
        for key, val in variables.items():
            rendered = rendered.replace(f"{{{{{key}}}}}", val)
        return rendered
    if isinstance(template, list):
        return [render_template(item, variables) for item in template]
    if isinstance(template, dict):
        return {k: render_template(v, variables) for k, v in template.items()}
    return template


def extract_json_path(data: Any, path: str | None) -> Any:
    """Extract a nested value from JSON using simple JSONPath syntax (e.g. $.choices[0].text)."""
    if not path:
        return None
    cleaned = path.strip()
    if cleaned in ("$", ""):
        return data
    if cleaned.startswith("$."):
        cleaned = cleaned[2:]
    elif cleaned.startswith("$"):
        cleaned = cleaned[1:]

    current: Any = data
    for key, index in _PATH_TOKEN_RE.findall(cleaned):
        if current is None:
            return None
        if key:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return None
        elif index:
            idx = int(index)
            if isinstance(current, list) and 0 <= idx < len(current):
                current = current[idx]
            else:
                return None
    return current
