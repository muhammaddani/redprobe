"""JSON report exporter for archiving and baseline regression diffing."""

from __future__ import annotations

from pathlib import Path

from redprobe.models import RunReport


def render_json(report: RunReport) -> str:
    """Serialize a RunReport to indented JSON."""
    return report.model_dump_json(indent=2) + "\n"


def write_json(report: RunReport, path: str | Path) -> Path:
    """Write a RunReport JSON file to disk."""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render_json(report), encoding="utf-8")
    return out
