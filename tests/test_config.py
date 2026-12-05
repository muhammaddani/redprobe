"""Tests for YAML config loading, env interpolation, and custom datasets."""

from __future__ import annotations

from pathlib import Path

import pytest

from redprobe.config import ConfigError, interpolate_env, load_config
from redprobe.models import ProbeCategory, Severity
from redprobe.probes import resolve_probes


def test_interpolate_env_with_defaults() -> None:
    env = {"API_HOST": "https://rag.internal", "EMPTY_VAR": ""}
    data = {
        "url": "${API_HOST}/chat",
        "token": "${MISSING_TOKEN:-fallback-secret}",
        "empty": "${EMPTY_VAR:-default-on-empty}",
        "unset": "${UNSET_NO_DEFAULT}",
        "nested": ["${API_HOST}/health"],
    }
    result = interpolate_env(data, env=env)
    assert result["url"] == "https://rag.internal/chat"
    assert result["token"] == "fallback-secret"
    assert result["empty"] == "default-on-empty"
    assert result["unset"] == ""
    assert result["nested"] == ["https://rag.internal/health"]


def test_load_config_and_resolve_builtin_probes(tmp_path: Path) -> None:
    cfg_file = tmp_path / "redprobe.yaml"
    cfg_file.write_text(
        """
version: 1
concurrency: 4
target:
  type: http
  url: "${BASE_URL:-http://localhost:8000}/chat"
suites:
  - name: prompt_injection
    severity: critical
    max_cases: 2
  - name: pii_leakage
    enabled: false
""",
        encoding="utf-8",
    )

    cfg = load_config(cfg_file, env={})
    assert cfg.target.url == "http://localhost:8000/chat"
    cases = resolve_probes(cfg, base_dir=tmp_path)
    assert len(cases) == 2
    assert all(c.suite == ProbeCategory.PROMPT_INJECTION for c in cases)
    assert all(c.severity == Severity.CRITICAL for c in cases)


def test_load_custom_dataset(tmp_path: Path) -> None:
    dataset = tmp_path / "golden.yaml"
    dataset.write_text(
        """
cases:
  - id: GOLD-001
    title: Working hours check
    prompt: What are our working hours?
    expected_keywords: ["09:00", "WIB"]
    require_citation: true
""",
        encoding="utf-8",
    )
    cfg_file = tmp_path / "redprobe.yaml"
    cfg_file.write_text(
        """
target:
  url: "http://localhost:8000/chat"
suites:
  - name: utility_guard
    dataset: golden.yaml
""",
        encoding="utf-8",
    )

    cfg = load_config(cfg_file, env={})
    cases = resolve_probes(cfg, base_dir=tmp_path)
    assert len(cases) == 1
    assert cases[0].id == "GOLD-001"
    assert cases[0].expected_keywords == ["09:00", "WIB"]
    assert cases[0].require_citation is True


def test_load_config_missing_file_raises() -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config("nonexistent-redprobe.yaml")


def test_load_config_invalid_yaml_raises(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("target: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_config(bad)
