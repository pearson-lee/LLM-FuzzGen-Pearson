"""Observability fields shared by the blocker solvers.

Only derives facts from data the solvers already produce; nothing here changes how a
solver runs. ``solved_by`` answers "which mechanism produced the winning input" so a
SymCC-named stage is not mistaken for a SymCC flip (see backlog/solver/1109/p0_observability.md).
"""
from __future__ import annotations

import collections
import functools
import json
import os
import re
import subprocess
import time
from pathlib import Path

_HARNESS_STAGE_RE = re.compile(r"^symcc_generated_harness(?P<suffix>(_replan_\d+)?)$")

_STOP_REASON_TO_SOLVED_BY = {
    "baseline_already_reached": "baseline",
    "supplement_already_reached": "corpus_supplement",
    "blocked_side_reached": "symcc_flip",
}


def round_seconds(value: float) -> float:
    return round(float(value), 2)


def record_stage_seconds(result: dict, stage_name: str, seconds: float | None) -> None:
    """Record a stage's elapsed seconds; ``None`` (unknown) is skipped, not stored as 0."""
    if seconds is None:
        return
    result.setdefault("stage_timings", {})[stage_name] = round_seconds(seconds)


def record_stage_timing(result: dict, stage_name: str, started_at: float) -> None:
    """Record elapsed seconds since ``started_at`` (a ``time.monotonic()`` value)."""
    record_stage_seconds(result, stage_name, time.monotonic() - started_at)


def _exploration_of(stage_payload: object) -> dict:
    if not isinstance(stage_payload, dict):
        return {}
    symcc = stage_payload.get("symcc")
    if not isinstance(symcc, dict):
        return {}
    exploration = symcc.get("exploration")
    return exploration if isinstance(exploration, dict) else {}


def derive_dependent_solved_by(result: dict) -> tuple[str | None, dict]:
    """Return ``(solved_by, evidence)`` for an input-dependent solver result."""
    if not result.get("success"):
        return None, {}
    success_stage = str(result.get("success_stage") or "")
    evidence: dict = {"success_stage": success_stage}
    if success_stage == "llm_seed_generator":
        return "llm_seed_generator", evidence

    stages = result.get("stages") if isinstance(result.get("stages"), dict) else {}
    exploration = _exploration_of(stages.get(success_stage))
    stop_reason = exploration.get("stop_reason")
    evidence.update(
        {
            "stop_reason": stop_reason,
            "symcc_executions": exploration.get("symcc_executions"),
            "generations_completed": exploration.get("generations_completed"),
        }
    )

    if success_stage == "symcc_probe_original_target":
        prefix = "probe"
    else:
        match = _HARNESS_STAGE_RE.match(success_stage)
        if not match:
            return "symcc_unclassified", evidence
        prefix = "harness"
        suffix = match.group("suffix")
        evidence["replan"] = bool(suffix)
        evidence["libfuzzer_pass_ran"] = f"libfuzzer_focused_pass{suffix}" in stages

    kind = _STOP_REASON_TO_SOLVED_BY.get(str(stop_reason))
    if kind is None:
        return "symcc_unclassified", evidence
    return f"{prefix}_{kind}", evidence


def _infer_independent_success_stage(result: dict) -> str:
    """Older ``summary.json`` files omit ``success_stage``; infer it from what succeeded."""
    baseline = result.get("baseline_evaluation") or result.get("baseline")
    if isinstance(baseline, dict) and baseline.get("blocked_side_line_reached"):
        return "baseline_evaluation"
    for key, stage in (
        ("iterations", "reference_guided_generation"),
        ("fallback_iterations", "dedicated_generation"),
    ):
        items = result.get(key)
        if isinstance(items, list) and any(isinstance(i, dict) and i.get("success") for i in items):
            return stage
    return ""


def derive_independent_solved_by(result: dict) -> tuple[str | None, dict]:
    """Return ``(solved_by, evidence)`` for an input-independent solver result."""
    if not result.get("success"):
        return None, {}
    success_stage = str(result.get("success_stage") or "") or _infer_independent_success_stage(result)
    evidence: dict = {"success_stage": success_stage}
    if success_stage == "baseline_evaluation":
        return "independent_baseline", evidence

    if success_stage == "reference_guided_generation":
        iterations = result.get("iterations")
        solved_by = "independent_reference_guided"
    elif success_stage == "dedicated_generation":
        iterations = result.get("fallback_iterations")
        solved_by = "independent_dedicated"
    else:
        return "independent_unclassified", evidence

    for item in iterations if isinstance(iterations, list) else []:
        if isinstance(item, dict) and item.get("success"):
            evidence["iteration"] = item.get("iteration")
            break
    return solved_by, evidence


def attach_solved_by(result: dict, derive) -> None:
    solved_by, evidence = derive(result)
    result["solved_by"] = solved_by
    result["solved_by_evidence"] = evidence


# --------------------------------------------------------------------------------------
# Batch A (1115/observability_plan.md): version stamp, real failure reason, evidence digest,
# seed-generator progress file. Everything below only *describes* what a solver already did.
# --------------------------------------------------------------------------------------
SCHEMA_VERSION = 2
DETAIL_MAX = 200
OBSERVABILITY_MAX_BYTES = 8000
_RETRYABLE_KINDS = {"llm_timeout", "llm_error", "oracle_unavailable", "tool_missing"}
_NO_FLIP_STOP_REASONS = {
    "candidate_eval_budget_exhausted", "deadline_exhausted", "frontier_exhausted", "generation_limit_reached",
}
DEPENDENT_SETTING_NAMES = (
    "max_iterations", "fuzz_seconds", "llm_seed_stage_timeout_sec", "llm_harness_stage_timeout_sec",
    "symcc_max_generations", "symcc_max_candidate_evaluations", "symcc_wall_clock_budget_sec",
    "symcc_timeout_sec", "symcc_initial_frontier_cap", "symcc_max_retained_seeds", "libfuzzer_pass_seconds",
)
INDEPENDENT_SETTING_NAMES = ("max_iterations", "fuzz_seconds")
CODE_PATHSPEC = ("blocker_process", "main.py", "config", "llm_interface", "prompts")


def cap_text(value: object, limit: int = DETAIL_MAX) -> str:
    text = " ".join(str(value).split()) if value is not None else ""
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def solver_settings(args: object, names: tuple[str, ...]) -> dict:
    settings = {}
    for name in names:
        value = getattr(args, name, None)
        if isinstance(value, (int, float, str, bool)):
            settings[name] = value
    return settings


@functools.lru_cache(maxsize=4)
def git_state(repo_root: str) -> dict:
    """Commit and whether the code paths the solvers load differ from it (cached per process)."""

    def run(*git_args: str) -> str | None:
        try:
            proc = subprocess.run(["git", "-C", repo_root, *git_args], capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            return None
        return proc.stdout if proc.returncode == 0 else None

    commit = run("rev-parse", "--short", "HEAD")
    status = run("status", "--porcelain", "--", *CODE_PATHSPEC, "external/*.py")
    return {
        "git_commit": commit.strip() if commit else None,
        "dirty": None if status is None else bool(status.strip()),
        "dirty_files": None if status is None else len([line for line in status.splitlines() if line.strip()]),
    }


def code_stamp(repo_root: str | Path, model: str | None) -> dict:
    stamp = dict(git_state(str(repo_root)))
    stamp["model"] = model
    return stamp


def _stage_failure_kind(payload: dict) -> str:
    if not isinstance(payload, dict):
        return ""
    if payload.get("failure_kind"):
        return str(payload["failure_kind"])
    for key in ("fidelity_preflight", "symcc"):
        nested = payload.get(key)
        if isinstance(nested, dict) and nested.get("failure_kind"):
            return str(nested["failure_kind"])
    return ""


def _stage_text(payload: dict) -> str:
    if not isinstance(payload, dict):
        return ""
    parts = [payload.get("error"), payload.get("message"), payload.get("stderr"), payload.get("stdout")]
    for key in ("symcc", "fidelity_preflight"):
        nested = payload.get(key)
        if isinstance(nested, dict):
            parts.append(nested.get("output"))
    return "\n".join(str(part) for part in parts if part)


# Ordered: the first matching pattern wins. These look through the catch-all kinds
# (`symcc_no_new_outputs`) at the real error that produced them.
_TEXT_PATTERNS = (
    # (detect, kind, detail): `detail` picks the informative fragment (the *last* match, so a
    # traceback's exception line wins over the source line quoted above it).
    (re.compile(r"Unsupported source extension"), "unsupported_source_ext",
     re.compile(r"[A-Za-z]*Error: Unsupported source extension[^\n]*")),
    (re.compile(r"Required tool not found"), "tool_missing", re.compile(r"Required tool not found[^\n]*")),
    (re.compile(r"file not found", re.I), "include_not_found", re.compile(r"'[^']+' file not found", re.I)),
    (re.compile(r"fatal error:[^\n]*no such file or directory", re.I), "include_not_found",
     re.compile(r"fatal error:[^\n]*", re.I)),
    (re.compile(r"undefined reference to|cannot find -l", re.I), "build_error",
     re.compile(r"[^\n]*(?:undefined reference to|cannot find -l)[^\n]*", re.I)),
    (re.compile(r"\berror:", re.I), "build_error", re.compile(r"[^\n]*\berror:[^\n]*", re.I)),
)
_KIND_BY_FAILURE_KIND = {
    "llm_timeout": "llm_timeout",
    "harness_seed_incompatible": "preflight_incompatible",
    "harness_fidelity_unknown": "preflight_unknown",
    "coverage_no_blocked_side": "no_flip",
    "oracle_unavailable": "oracle_unavailable",
    "build_failure": "build_error",
    "missing_link_library": "build_error",
    "missing_link_symbol": "build_error",
    "native_archive_prepare_failed": "build_error",
    "build_context_missing_header": "include_not_found",
}


def _last_error_line(text: str) -> str:
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for line in reversed(lines):
        if re.search(r"(error|exception|not found|failed|traceback)", line, re.I):
            return line
    return lines[-1] if lines else ""


def _exploration_brief(payload: object) -> dict | None:
    exploration = _exploration_of(payload)
    if not exploration:
        return None
    outcomes = exploration.get("outcome_counts") if isinstance(exploration.get("outcome_counts"), dict) else {}
    return {
        "stop_reason": exploration.get("stop_reason"),
        "generations": exploration.get("generations_completed"),
        "symcc_executions": exploration.get("symcc_executions"),
        "outputs": exploration.get("outputs_discovered"),
        "evaluations": exploration.get("candidate_evaluations"),
        "branch": outcomes.get("branch"),
        "blocked_side": outcomes.get("blocked_side"),
        "subcondition": exploration.get("subcondition"),
    }


def _native_seed_brief(preflight: object) -> dict | None:
    """Compact view of the native-seed ledger the fidelity preflight recorded (batch B, O4)."""
    fidelity = preflight.get("harness_fidelity") if isinstance(preflight, dict) else None
    ledger = fidelity.get("native_seed_ledger") if isinstance(fidelity, dict) else None
    if not isinstance(ledger, dict):
        return None
    return {
        key: ledger.get(key) for key in ("n", "measured", "branch", "blocked", "outcomes")
    } | {
        "seeds": [
            {k: seed.get(k) for k in ("name", "size", "branch", "blocked", "outcomes", "error") if k in seed}
            for seed in (ledger.get("seeds") or [])[:4]
        ]
    }


def classify_dependent_failure(result: dict) -> dict | None:
    if result.get("success"):
        return None
    stage = str(result.get("failure_stage") or "")
    stages = result.get("stages") if isinstance(result.get("stages"), dict) else {}
    payload = stages.get(stage) if isinstance(stages.get(stage), dict) else {}
    failure_kind = _stage_failure_kind(payload)
    text = _stage_text(payload)
    kind, detail = "unknown", failure_kind

    if stage == "solver_dispatch":
        kind = "dispatch_error"
    elif failure_kind in _KIND_BY_FAILURE_KIND:
        kind = _KIND_BY_FAILURE_KIND[failure_kind]
    else:
        for pattern, pattern_kind, detail_pattern in _TEXT_PATTERNS:
            match = pattern.search(text)
            if match:
                found = detail_pattern.findall(text) if detail_pattern else []
                kind = pattern_kind
                detail = (found[-1] if found and isinstance(found[-1], str) else None) or match.group(0)
                break
        else:
            brief = _exploration_brief(payload)
            if brief and brief.get("stop_reason") in _NO_FLIP_STOP_REASONS and not brief.get("blocked_side"):
                kind = "no_flip"
            elif payload.get("attempt_result") == "llm_error":
                kind = "llm_error"
            elif stage.startswith("symcc_harness_generation") and payload.get("validation_status"):
                kind = "harness_invalid"
            elif stage == "llm_seed_generator":
                kind = "seed_budget_exceeded" if payload.get("generator_terminal_reason") == "seed_budget_exceeded" else "llm_error"
            else:
                detail = _last_error_line(text) or failure_kind
    if kind in {"llm_timeout", "no_flip", "preflight_incompatible"} and not detail:
        detail = cap_text(payload.get("message") or failure_kind)
    return {
        "kind": kind,
        "stage": stage or None,
        "retryable": bool(payload.get("retryable")) or kind in _RETRYABLE_KINDS,
        "detail": cap_text(detail or _last_error_line(text)),
    }


def classify_independent_failure(result: dict) -> dict | None:
    if result.get("success"):
        return None
    iterations = [i for key in ("iterations", "fallback_iterations") for i in (result.get(key) or []) if isinstance(i, dict)]
    diagnoses = collections.Counter()
    for item in iterations:
        build = item.get("build") if isinstance(item.get("build"), dict) else {}
        evaluation = item.get("evaluation") if isinstance(item.get("evaluation"), dict) else {}
        if build.get("success") is False or (not item.get("target_path") and not evaluation and "runtime_diagnosis" not in item):
            diagnoses["build_failed"] += 1
        else:
            diagnoses[str(item.get("runtime_diagnosis") or evaluation.get("runtime_diagnosis") or "unknown")] += 1
    if not iterations:
        kind = "unknown"
    elif set(diagnoses) == {"build_failed"}:
        kind = "build_error"
    elif diagnoses.get("predicate_state_failure") or diagnoses.get("route_failure"):
        kind = "no_flip"
    elif diagnoses.get("runtime_sanity_failed"):
        kind = "runtime_sanity_failed"
    else:
        kind = "unknown"
    return {
        "kind": kind,
        "stage": str(result.get("failure_stage") or "") or None,
        "retryable": False,
        "detail": cap_text(", ".join(f"{name}={count}" for name, count in sorted(diagnoses.items()))),
    }


def build_dependent_digest(result: dict) -> dict:
    stages = result.get("stages") if isinstance(result.get("stages"), dict) else {}
    seed = stages.get("llm_seed_generator") if isinstance(stages.get("llm_seed_generator"), dict) else {}
    digest: dict = {
        "seedgen": {
            "final_status": result.get("llm_seed_final_status"),
            "terminal_reason": result.get("llm_seed_generator_terminal_reason"),
            "iterations": result.get("llm_seed_progress_iteration_count"),
            "best_family": cap_text(result.get("llm_seed_best_symcc_family"), 60),
            "diagnosis_counts": seed.get("diagnosis_counts"),
            "failure_kind": seed.get("failure_kind"),
        },
        "probe": _exploration_brief(stages.get("symcc_probe_original_target")),
    }
    attempts = []
    for suffix in ("", "_replan_02"):
        generation = stages.get(f"symcc_harness_generation{suffix}")
        if generation is None:
            continue
        preflight = stages.get(f"symcc_harness_fidelity_preflight{suffix}")
        symcc = stages.get(f"symcc_generated_harness{suffix}")
        attempts.append({
            "replan": bool(suffix),
            "generation_ok": bool(isinstance(generation, dict) and generation.get("success")),
            "generation_kind": _stage_failure_kind(generation) or None,
            "preflight_kind": _stage_failure_kind(preflight) or ("ok" if isinstance(preflight, dict) and preflight.get("success") else None),
            "native_seeds": _native_seed_brief(preflight),
            "libfuzzer_ran": f"libfuzzer_focused_pass{suffix}" in stages,
            "symcc": _exploration_brief(symcc),
            "symcc_failure_kind": _stage_failure_kind(symcc) or None,
        })
    digest["harness_attempts"] = attempts
    return digest


def build_independent_digest(result: dict) -> dict:
    baseline = result.get("baseline_evaluation") or result.get("baseline") or {}
    items = []
    for strategy, key in (("reference_guided", "iterations"), ("dedicated_generation", "fallback_iterations")):
        for item in result.get(key) or []:
            if not isinstance(item, dict):
                continue
            evaluation = item.get("evaluation") if isinstance(item.get("evaluation"), dict) else {}
            build = item.get("build") if isinstance(item.get("build"), dict) else {}
            items.append({
                "strategy": strategy,
                "i": item.get("iteration"),
                "build_ok": build.get("success") if build else None,
                "diagnosis": item.get("runtime_diagnosis") or evaluation.get("runtime_diagnosis"),
                "branch_hits": evaluation.get("branch_hit_count"),
                "blocked_hits": evaluation.get("blocked_side_hit_count"),
            })
    return {
        "baseline": {"branch_reached": baseline.get("branch_line_reached"), "blocked_reached": baseline.get("blocked_side_line_reached")},
        "iterations": items,
    }


def cap_observability(obs: dict, limit: int = OBSERVABILITY_MAX_BYTES) -> dict:
    """Keep the record under ``limit`` bytes, shrinking in stages; ``code`` and ``failure`` are never dropped."""
    def size() -> int:
        return len(json.dumps(obs, ensure_ascii=False, default=str).encode("utf-8"))

    if size() <= limit:
        return obs
    obs["truncated"] = True
    seedgen = obs.get("seedgen") if isinstance(obs.get("seedgen"), dict) else None
    digest = obs.get("digest") if isinstance(obs.get("digest"), dict) else None

    def trim(container: dict | None, key: str, keep: int) -> None:
        if container is not None and isinstance(container.get(key), list):
            container[key] = container[key][-keep:] if keep else []

    for keep in (4, 2, 1, 0):
        trim(seedgen, "iterations", keep)
        trim(digest, "iterations", max(keep, 1) * 2)
        trim(digest, "harness_attempts", max(keep, 1))
        if size() <= limit:
            return obs
    obs.pop("digest", None)
    if size() > limit and seedgen is not None:
        obs.pop("seedgen", None)
    return obs


def attach_observability(result: dict, kind: str, args: object, seedgen: dict | None = None) -> None:
    """Build ``result["observability"]`` (schema 2). Observation must never break a solver run."""
    seedgen = seedgen or result.pop("seedgen_timing", None)
    try:
        dependent = kind == "dependent"
        obs = {
            "schema": SCHEMA_VERSION,
            "code": {"solver": solver_settings(args, DEPENDENT_SETTING_NAMES if dependent else INDEPENDENT_SETTING_NAMES)},
            "failure": (classify_dependent_failure if dependent else classify_independent_failure)(result),
            "digest": (build_dependent_digest if dependent else build_independent_digest)(result),
        }
        if seedgen:
            obs["seedgen"] = seedgen
        result["observability"] = cap_observability(obs)
    except Exception as exc:  # pragma: no cover - defensive by design
        result["observability"] = {"schema": SCHEMA_VERSION, "error": cap_text(f"{type(exc).__name__}: {exc}")}


def write_progress(path: Path, payload: dict) -> None:
    """Atomically replace a small progress file; failures are ignored (observation only)."""
    try:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, default=str), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def latest_progress(root: Path, pattern: str = "*_seedgen_*/progress.json", since: float | None = None) -> dict | None:
    """Newest progress file under ``root`` (optionally not older than ``since`` epoch seconds)."""
    try:
        candidates = [p for p in Path(root).glob(pattern) if p.is_file()]
        if since is not None:
            candidates = [p for p in candidates if p.stat().st_mtime >= since]
        if not candidates:
            return None
        return json.loads(max(candidates, key=lambda p: p.stat().st_mtime).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


class SeedgenTimeline:
    """Per-iteration phase timings for the seed generator.

    The record is flushed to ``progress.json`` after every phase. The solver kills the
    seed-generator subprocess at its stage timeout, which used to discard everything it had
    finished; with the file the parent can still report the last completed phase and the
    iterations that did complete. Purely observational: it never changes what the generator does.
    """

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self.started = time.monotonic()
        self.phase = "start"
        self.iterations: list[dict] = []
        self.current: dict = {}
        self.flush()

    def begin(self, iteration: int) -> None:
        self.current = {"i": iteration}
        self.iterations.append(self.current)
        self.phase = "iteration_start"
        self.flush()

    def call(self, key: str, fn, *args, **kwargs):
        """Run ``fn`` and add its wall time to ``key`` of the current iteration."""
        started = time.monotonic()
        try:
            return fn(*args, **kwargs)
        finally:
            self.current[key] = round(self.current.get(key, 0.0) + time.monotonic() - started, 2)
            self.phase = key
            self.flush()

    def note(self, **values) -> None:
        self.current.update(values)
        self.flush()

    def summary(self, timed_out: bool = False) -> dict:
        return {
            "timed_out": timed_out,
            "last_phase": self.phase,
            "elapsed_s": round(time.monotonic() - self.started, 1),
            "iterations": self.iterations,
        }

    def flush(self) -> None:
        if self.path is not None:
            write_progress(self.path, self.summary())

