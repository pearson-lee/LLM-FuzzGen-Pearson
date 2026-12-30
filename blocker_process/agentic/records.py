"""What a case leaves behind, and the command that shows token usage.

    python -m blocker_process.agentic.records usage <experiment dir> [--blocker <id>]

Formats: specs/001-blocker-case-outcome/contracts/records.md
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from blocker_process.agentic.case import Candidate, Evidence, Outcome, Verdict
from blocker_process.blocker_artifacts import blocker_artifact_id

USAGE_FIELDS = ("llm_calls", "input_tokens", "output_tokens", "max_call_input_tokens")
UNKNOWN = "無紀錄"


class CaseRecords:
    """Writes the files of one case. Safe to use from tools that run in parallel."""

    def __init__(self, case_dir: Path):
        self.case_dir = Path(case_dir)
        self._lock = threading.Lock()
        self._evidence_count = 0
        self._keep_previous_attempt()

    def _keep_previous_attempt(self) -> None:
        """An interrupted blocker can be tried again; its earlier records stay."""
        self.case_dir.mkdir(parents=True, exist_ok=True)
        earlier = [path for path in self.case_dir.iterdir() if path.name != "previous"]
        if not earlier:
            return
        previous = self.case_dir / "previous"
        number = len(list(previous.iterdir())) + 1 if previous.exists() else 1
        target = previous / str(number)
        target.mkdir(parents=True)
        for path in earlier:
            path.rename(target / path.name)

    def trace(self, event: str, **fields) -> None:
        line = {"timestamp": datetime.now().astimezone().isoformat(timespec="milliseconds"), "event": event, **fields}
        with self._lock, (self.case_dir / "trace.jsonl").open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(line, ensure_ascii=False, default=str) + "\n")

    def add_evidence(self, tool: str, args: dict, kind: str, harness: str | None, content: str) -> Evidence:
        with self._lock:
            self._evidence_count += 1
            evidence_id = f"E{self._evidence_count}"
        relative = f"evidence/{evidence_id}.txt"
        evidence = Evidence(evidence_id, tool, args, kind, harness, relative)
        path = self.case_dir / relative
        path.parent.mkdir(exist_ok=True)
        path.write_text(content, encoding="utf-8")
        self.trace("evidence", **asdict(evidence))
        return evidence

    def write_candidate(self, candidate: Candidate) -> None:
        """The checks of one submission. Its code is already in the same directory."""
        directory = self.case_dir / "candidates"
        directory.mkdir(exist_ok=True)
        self._write_json(directory / f"{candidate.candidate_id}.json", asdict(candidate))

    def write_verdict(self, verdict: Verdict) -> Path:
        return self._write_json(self.case_dir / "verdict.json", asdict(verdict))

    def write_outcome(self, outcome: Outcome) -> Path:
        return self._write_json(self.case_dir / "outcome.json", asdict(outcome))

    @staticmethod
    def _write_json(path: Path, content: dict) -> Path:
        path.write_text(json.dumps(content, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8")
        return path


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def read_attempts(run_dir: Path) -> list[dict]:
    """Attempts of both engines. Records from before the switch existed are legacy ones."""
    defaults = {"engine": "legacy", **dict.fromkeys(USAGE_FIELDS)}
    return [{**defaults, **row} for row in _read_jsonl(Path(run_dir) / "blocker_attempts.jsonl")]


def _shown(value) -> str:
    return UNKNOWN if value is None else str(value)


def _blocker_id(row: dict) -> str:
    return blocker_artifact_id(row.get("function_name"), row.get("branch_line_number"))


def _print_run(rows: list[dict]) -> None:
    print("\t".join(("blocker", "function", "engine", "result", *USAGE_FIELDS)))
    for row in rows:
        cells = [_blocker_id(row), row.get("function_name"), row["engine"], row.get("attempt_result")]
        print("\t".join(_shown(cell) for cell in [*cells, *(row[name] for name in USAGE_FIELDS)]))


def _print_calls(trace: Path) -> None:
    print("\t".join(("call", "input_tokens", "output_tokens", "seconds")))
    calls = [row for row in _read_jsonl(trace) if row["event"] == "llm_call"]
    for number, row in enumerate(calls, start=1):
        cells = (number, row.get("input_tokens"), row.get("output_tokens"), row.get("seconds"))
        print("\t".join(_shown(cell) for cell in cells))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m blocker_process.agentic.records")
    usage = parser.add_subparsers(dest="command", required=True).add_parser("usage", help="Show token usage.")
    usage.add_argument("run_dir", type=Path)
    usage.add_argument("--blocker", help="A blocker id; also lists each call of the agentic engine.")
    args = parser.parse_args(argv)
    try:
        rows = read_attempts(args.run_dir)
    except FileNotFoundError as exc:
        print(f"No attempts recorded: {exc.filename}", file=sys.stderr)
        return 1
    if args.blocker:
        rows = [row for row in rows if _blocker_id(row) == args.blocker]
    _print_run(rows)
    if args.blocker:
        trace = args.run_dir / "blockers" / args.blocker / "agentic" / "trace.jsonl"
        if trace.is_file():
            _print_calls(trace)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
