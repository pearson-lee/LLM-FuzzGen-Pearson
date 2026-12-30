"""Optional log of the tokens each LLM call used, for one blocker at a time.

`run_all_fuzzer` solves projects in parallel threads, so the destination is a
context variable. Solvers run as child processes and get it from their
environment instead.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
from contextvars import ContextVar
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

ENV_VAR = "LLM_FUZZGEN_USAGE_LOG"
_destination: ContextVar[str | None] = ContextVar("llm_usage_log", default=None)


def _current() -> str | None:
    return _destination.get() or os.environ.get(ENV_VAR)


def child_env() -> dict[str, str] | None:
    """The environment for a child process, or None to inherit the current one."""
    path = _current()
    return {**os.environ, ENV_VAR: path} if path else None


def record(message, model: str | None) -> None:
    """Log one model reply. Does nothing unless a destination was chosen."""
    path = _current()
    if not path:
        return
    usage = getattr(message, "usage_metadata", None) or {}
    entry = {
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "model": model,
        "input_tokens": usage.get("input_tokens"),
        "output_tokens": usage.get("output_tokens"),
    }
    try:
        # One append-mode write per line keeps parallel processes from mixing lines.
        with open(path, "a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry) + "\n")
    except OSError as exc:
        logger.warning("Failed to log LLM usage to %s: %s", path, exc)


class Usage:
    """The calls logged after this object was created."""

    def __init__(self, path: Path | None):
        self._path = path
        self._offset = path.stat().st_size if path and path.is_file() else 0

    def calls(self) -> list[dict]:
        if self._path is None or not self._path.is_file():
            return []
        with self._path.open("rb") as stream:
            stream.seek(self._offset)
            return [json.loads(line) for line in stream.read().decode("utf-8").splitlines()]

    def models(self) -> list[str]:
        return sorted({call["model"] for call in self.calls() if call["model"]})

    def totals(self) -> dict[str, int | None]:
        """Sums, or None where a number is unknown. A partial sum would look like a real one."""
        calls = self.calls()

        def combine(function, key):
            values = [call[key] for call in calls]
            return function(values) if values and None not in values else None

        return {
            "llm_calls": len(calls) or None,
            "input_tokens": combine(sum, "input_tokens"),
            "output_tokens": combine(sum, "output_tokens"),
            "max_call_input_tokens": combine(max, "input_tokens"),
        }


@contextlib.contextmanager
def recording(path: Path | None):
    """Log every LLM call made in this block, including those of child processes."""
    if path is None:
        yield Usage(None)
        return
    path = Path(path).resolve()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        logger.warning("LLM usage will not be logged to %s: %s", path, exc)
    token = _destination.set(str(path))
    try:
        yield Usage(path)
    finally:
        _destination.reset(token)
