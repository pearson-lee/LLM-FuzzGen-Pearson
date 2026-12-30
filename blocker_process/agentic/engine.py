"""Entry point of the agentic engine: one blocker in, one result in the legacy format out.

Contract: specs/001-blocker-case-outcome/contracts/engine.md
"""

from __future__ import annotations

import argparse
import logging
import time
from datetime import datetime
from pathlib import Path

from blocker_process.agentic.case import CHECK_ORDER, Case, Outcome, Verdict
from blocker_process.agentic.records import CaseRecords
from blocker_process.agentic.workspace import Workspace
from blocker_process.blocker_artifacts import blocker_artifact_id
from blocker_process.blocker_classifier import (
    _infer_pipeline_methods,
    infer_attempt_result,
    resolve_fuzz_target_path,
)

logger = logging.getLogger(__name__)

REPO_ROOT = Path(__file__).resolve().parents[2]


def run_main_agent(
    args: argparse.Namespace, case: Case, records: CaseRecords, workspace: Workspace
) -> Outcome | Verdict:
    raise NotImplementedError("The main agent is not built yet (tasks T023-T039); use --blocker-engine legacy.")


def hand_off(args: argparse.Namespace, case: Case, verdict: Verdict) -> dict:
    """Run the existing solver and return its `run_program` result."""
    raise NotImplementedError("The hand-off to the existing solvers is not built yet (tasks T040-T048).")


def solve(args: argparse.Namespace) -> dict:
    started_at = time.perf_counter()
    case_dir = _case_dir(args)
    case = verdict = pipeline_output = None
    records = None
    try:
        harness_path = getattr(args, "fuzz_file", None) or resolve_fuzz_target_path(
            args.project_name, args.target_name
        )
        if not harness_path:
            raise FileNotFoundError(f"Cannot find the harness of target {args.target_name}")
        args.fuzz_file = str(harness_path)
        with Workspace(args.project_name, case_dir, Path(harness_path).suffix) as workspace:
            records = CaseRecords(case_dir)
            case = _new_case(args, Path(harness_path), case_dir)
            result = run_main_agent(args, case, records, workspace)
        # The candidates are gone here, so the existing solver starts from the original harness.
        if isinstance(result, Verdict):
            verdict = result
            records.write_verdict(verdict)
            pipeline_output = hand_off(args, case, verdict)
            attempt = infer_attempt_result(verdict.dependency, pipeline_output["returncode"], pipeline_output)
            result = Outcome("handed_off", verdict.reason, "legacy_solver" if attempt == "success" else None)
        outcome = result
    except Exception as exc:
        logger.exception("The agentic engine failed on %s:%s", args.function_name, args.branch_line_number)
        outcome = Outcome("interrupted", f"{type(exc).__name__}: {exc}")
    except BaseException as exc:
        # Ctrl-C and the like must still stop the program, but not without a record.
        if records is not None:
            records.write_outcome(Outcome("interrupted", type(exc).__name__))
        raise

    if case is not None:
        case.finish(outcome)
    if records is not None:
        records.write_outcome(outcome)
    return _legacy_format(
        case, case_dir, outcome, verdict, pipeline_output, round(time.perf_counter() - started_at, 3)
    )


def _case_dir(args: argparse.Namespace) -> Path:
    if getattr(args, "output_root", None):
        return Path(args.output_root) / "agentic"
    blocker = blocker_artifact_id(args.function_name, args.branch_line_number)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return REPO_ROOT / "artifacts" / "agentic" / f"{stamp}_{args.project_name}_{blocker}"


def _new_case(args: argparse.Namespace, harness_path: Path, case_dir: Path) -> Case:
    return Case(
        case_id=str(case_dir.parent),
        project=args.project_name,
        function=args.function_name,
        source_file=getattr(args, "source_api_file", None),
        branch_line=int(args.branch_line_number),
        blocked_side_line=int(args.blocked_side_line_number),
        original_harness=harness_path.read_text(encoding="utf-8", errors="replace"),
    )


def _legacy_format(
    case: Case | None,
    case_dir: Path,
    outcome: Outcome,
    verdict: Verdict | None,
    pipeline_output: dict | None,
    seconds: float,
) -> dict:
    dependency = verdict.dependency if verdict else None
    methods = ["main_agent"]
    if pipeline_output is not None:
        methods += _infer_pipeline_methods(dependency, pipeline_output)
        attempt_result = infer_attempt_result(dependency, pipeline_output["returncode"], pipeline_output)
    else:
        if outcome.solved_by == "seed_probe":
            methods.append("seed_probe")
        attempt_result = "success" if outcome.success else "failed"
        if outcome.kind == "interrupted":
            attempt_result = "pipeline_error"
        pipeline_output = {
            "returncode": 0 if outcome.success else 1,
            "stdout": "",
            "stderr": "",
            "parsed_output": {
                "success": outcome.success,
                "attempt_result": attempt_result,
                "success_stage": outcome.solved_by,
                "failure_stage": None if outcome.success else outcome.kind,
                "output_dir": str(case_dir),
                "summary_path": str(case_dir / "outcome.json"),
                "pipeline_methods": methods,
            },
        }
    candidates = case.candidates if case else []
    return {
        "success": outcome.success,
        "attempt_result": attempt_result,
        "dependency_result": dependency,
        "reason": outcome.reason,
        "pipeline_methods": methods,
        "pipeline_returncode": pipeline_output["returncode"],
        "pipeline_output": pipeline_output,
        # The legacy engine returns its classifier exchange here; this engine keeps a trace instead.
        "prompt": "",
        "response_text": "",
        "parsed_result": None,
        "agentic": {
            "outcome_kind": outcome.kind,
            "outcome_reason": outcome.reason,
            "solved_by": outcome.solved_by,
            "candidates_submitted": len(candidates),
            "furthest_check": max(
                (candidate.furthest_check for candidate in candidates if candidate.furthest_check),
                key=CHECK_ORDER.index,
                default=None,
            ),
            "solved_at_call": None,
            "case_dir": str(case_dir),
            "step_seconds": {"total": seconds},
        },
    }
