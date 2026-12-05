"""Persist redacted HTTP evidence. Never write live credentials to disk."""

from __future__ import annotations

from pathlib import Path

from .github_client import APIExchange
from .redaction import redact  # Re-export for existing CLI and tests.


def save_evidence(exchange: APIExchange, filename: str, directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / filename
    path.write_text(redact(exchange.formatted_evidence()), encoding="utf-8")
    return path
