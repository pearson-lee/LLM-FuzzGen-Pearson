import json
import re
import time
from pathlib import Path

import pytest

from blocker_process.dependent.input_dependent_solver import build_solver_summary as dependent_summary
from blocker_process.independent.input_independent_solver import build_solver_summary as independent_summary
from blocker_process.solver_observability import (
    attach_solved_by,
    derive_dependent_solved_by,
    derive_independent_solved_by,
    record_stage_seconds,
    record_stage_timing,
)
from main import _solver_observability_fields

REPO_ROOT = Path(__file__).resolve().parents[1]


def _symcc_stage(stop_reason, executions=0, generations=0):
    return {
        "success": True,
        "symcc": {
            "exploration": {
                "stop_reason": stop_reason,
                "symcc_executions": executions,
                "generations_completed": generations,
            }
        },
    }


def _dependent_result(success_stage, stage_payload, extra_stages=None):
    stages = {success_stage: stage_payload}
    stages.update(extra_stages or {})
    return {"success": True, "success_stage": success_stage, "stages": stages}


def test_dependent_failure_has_no_solved_by():
    assert derive_dependent_solved_by({"success": False, "failure_stage": "symcc_generated_harness"}) == (None, {})


def test_dependent_llm_seed_generator():
    solved_by, evidence = derive_dependent_solved_by({"success": True, "success_stage": "llm_seed_generator"})
    assert solved_by == "llm_seed_generator"
    assert evidence == {"success_stage": "llm_seed_generator"}


@pytest.mark.parametrize(
    "stop_reason, expected",
    [
        ("baseline_already_reached", "probe_baseline"),
        ("supplement_already_reached", "probe_corpus_supplement"),
        ("blocked_side_reached", "probe_symcc_flip"),
        ("deadline_exhausted", "symcc_unclassified"),
    ],
)
def test_dependent_probe_stage(stop_reason, expected):
    result = _dependent_result("symcc_probe_original_target", _symcc_stage(stop_reason, executions=7, generations=2))
    solved_by, evidence = derive_dependent_solved_by(result)
    assert solved_by == expected
    assert evidence["stop_reason"] == stop_reason
    assert evidence["symcc_executions"] == 7
    assert evidence["generations_completed"] == 2


def test_dependent_harness_baseline_is_not_credited_to_symcc():
    # Mirrors toml 427 / lcms 1590: stage is named symcc_generated_harness but SymCC never ran.
    result = _dependent_result(
        "symcc_generated_harness",
        _symcc_stage("baseline_already_reached"),
        extra_stages={"libfuzzer_focused_pass": {"corpus_dir": "x"}},
    )
    solved_by, evidence = derive_dependent_solved_by(result)
    assert solved_by == "harness_baseline"
    assert evidence["symcc_executions"] == 0
    assert evidence["libfuzzer_pass_ran"] is True
    assert evidence["replan"] is False


def test_dependent_harness_flip_and_supplement():
    flip = derive_dependent_solved_by(
        _dependent_result("symcc_generated_harness", _symcc_stage("blocked_side_reached", 40, 3))
    )
    assert flip[0] == "harness_symcc_flip"
    assert flip[1]["libfuzzer_pass_ran"] is False
    supplement = derive_dependent_solved_by(
        _dependent_result("symcc_generated_harness", _symcc_stage("supplement_already_reached"))
    )
    assert supplement[0] == "harness_corpus_supplement"


def test_dependent_replan_stage_checks_matching_libfuzzer_stage():
    result = _dependent_result(
        "symcc_generated_harness_replan_02",
        _symcc_stage("baseline_already_reached"),
        extra_stages={"libfuzzer_focused_pass": {"corpus_dir": "first-attempt-only"}},
    )
    solved_by, evidence = derive_dependent_solved_by(result)
    assert solved_by == "harness_baseline"
    assert evidence["replan"] is True
    # The first attempt's libFuzzer pass must not be credited to the replan attempt.
    assert evidence["libfuzzer_pass_ran"] is False


def test_dependent_missing_exploration_is_unclassified_not_crash():
    result = _dependent_result("symcc_generated_harness", {"success": True})
    solved_by, evidence = derive_dependent_solved_by(result)
    assert solved_by == "symcc_unclassified"
    assert evidence["stop_reason"] is None


def test_dependent_unknown_stage_is_unclassified():
    assert derive_dependent_solved_by({"success": True, "success_stage": "something_new"})[0] == "symcc_unclassified"


def test_independent_stages():
    assert derive_independent_solved_by({"success": False}) == (None, {})
    assert derive_independent_solved_by({"success": True, "success_stage": "baseline_evaluation"})[0] == (
        "independent_baseline"
    )
    reference = {
        "success": True,
        "success_stage": "reference_guided_generation",
        "iterations": [{"iteration": 1, "success": False}, {"iteration": 2, "success": True}],
    }
    assert derive_independent_solved_by(reference) == (
        "independent_reference_guided",
        {"success_stage": "reference_guided_generation", "iteration": 2},
    )
    dedicated = {
        "success": True,
        "success_stage": "dedicated_generation",
        "iterations": [{"iteration": 1, "success": False}],
        "fallback_iterations": [{"iteration": 1, "success": True}],
    }
    assert derive_independent_solved_by(dedicated)[1]["iteration"] == 1
    assert derive_independent_solved_by({"success": True, "success_stage": "?"})[0] == "independent_unclassified"


def test_independent_infers_stage_from_old_summary_shape():
    assert derive_independent_solved_by({"success": True, "baseline": {"blocked_side_line_reached": True}})[0] == (
        "independent_baseline"
    )
    ref = {"success": True, "iterations": [{"iteration": "2", "success": True}], "fallback_iterations": []}
    assert derive_independent_solved_by(ref) == (
        "independent_reference_guided",
        {"success_stage": "reference_guided_generation", "iteration": "2"},
    )
    ded = {"success": True, "iterations": [{"success": False}], "fallback_iterations": [{"iteration": "1", "success": True}]}
    assert derive_independent_solved_by(ded)[0] == "independent_dedicated"
    assert derive_independent_solved_by({"success": True})[0] == "independent_unclassified"


def test_record_stage_seconds_skips_unknown_and_rounds():
    result: dict = {}
    record_stage_seconds(result, "a", None)
    assert "stage_timings" not in result
    record_stage_seconds(result, "a", 1.23456)
    assert result["stage_timings"] == {"a": 1.23}
    started = time.monotonic() - 2.0
    record_stage_timing(result, "b", started)
    assert 1.9 <= result["stage_timings"]["b"] <= 2.5


def test_attach_solved_by_always_sets_both_keys():
    result = {"success": False}
    attach_solved_by(result, derive_dependent_solved_by)
    assert result["solved_by"] is None and result["solved_by_evidence"] == {}


def test_summaries_carry_new_fields():
    result = {
        "success": True,
        "success_stage": "baseline_evaluation",
        "solved_by": "independent_baseline",
        "solved_by_evidence": {"success_stage": "baseline_evaluation"},
        "stage_timings": {"baseline_evaluation": 3.5},
        "baseline_evaluation": {},
        "iterations": [],
    }
    from types import SimpleNamespace

    args = SimpleNamespace(
        project_name="p", function_name="f", branch_line_number="1", blocked_side_line_number="2",
        fuzz_file="/x/t.cc", target_name=None,
    )
    summary = independent_summary(args, result)
    assert summary["solved_by"] == "independent_baseline"
    assert summary["success_stage"] == "baseline_evaluation"
    assert summary["stage_timings"] == {"baseline_evaluation": 3.5}
    dep_summary = dependent_summary(args, result | {"stages": {}})
    assert dep_summary["solved_by"] == "independent_baseline"
    assert dep_summary["stage_timings"] == {"baseline_evaluation": 3.5}


def test_main_fields_default_to_none_and_pass_through():
    empty = _solver_observability_fields(None, None)
    assert set(empty) == {
        "observability", "solved_by", "solved_by_evidence", "stage_timings",
        "context_collection_seconds", "classification_seconds", "solver_seconds",
    }
    assert all(value is None for value in empty.values())
    fields = _solver_observability_fields(
        {"classification_seconds": 12.5, "solver_seconds": 300.0, "context_collection_seconds": 4.0},
        {"solved_by": "harness_baseline", "solved_by_evidence": {"a": 1}, "stage_timings": {"s": 1.0}},
    )
    assert fields["solved_by"] == "harness_baseline"
    assert fields["classification_seconds"] == 12.5
    json.dumps(fields)  # must be serialisable for the jsonl writers


def _real_summary(experiment, blocker_prefix):
    root = REPO_ROOT / "experiments" / experiment / "blockers"
    matches = sorted(root.glob(f"{blocker_prefix}_*/symbolic_run/*/summary.json")) if root.is_dir() else []
    if not matches:
        pytest.skip("experiment artifacts are git-ignored and not present on this machine")
    return json.loads(matches[-1].read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "experiment, blocker_prefix",
    [
        ("20261028_132915_run_all_fuzzer", "blocker_427"),
        ("20261030_133142_run_all_fuzzer", "blocker_1590"),
    ],
)
def test_real_retained_dependent_successes_are_harness_baseline(experiment, blocker_prefix):
    summary = _real_summary(experiment, blocker_prefix)
    assert summary["success_stage"] == "symcc_generated_harness"
    solved_by, evidence = derive_dependent_solved_by(summary)
    assert solved_by == "harness_baseline"
    assert evidence["symcc_executions"] == 0


# --- main.run_blocker_pipeline wiring: what actually lands in blocker_attempts.jsonl -----------

from types import SimpleNamespace  # noqa: E402

import main  # noqa: E402

LEGACY_KEYS = {
    "analysis_trace", "attempt_result", "blocked_side_line_number", "branch_line_number",
    "classify_elapsed_seconds", "dependency_result", "event", "function_name", "pipeline_elapsed_seconds",
    "pipeline_failure_stage", "pipeline_methods", "pipeline_output_dir", "pipeline_returncode",
    "pipeline_success", "pipeline_success_stage", "pipeline_summary_path", "project", "reason",
    "run_id", "selection_score", "success", "target_name", "timestamp",
}
NEW_KEYS = {
    "observability", "solved_by", "solved_by_evidence", "stage_timings",
    "context_collection_seconds", "classification_seconds", "solver_seconds",
}


def _run_pipeline_with_classifier(monkeypatch, tmp_path, classifier):
    blocker = {
        "function_name": "f", "source_file": "/src/demo/f.c", "branch_line_number": "10",
        "blocked_side_line_number": "11", "best_target": "t", "project_blocker_state": "stalled_at_branch",
        "project_branch_hit_count": 1, "project_blocked_hit_count": 0,
    }
    blocker_json = tmp_path / "branch-blockers.json"
    blocker_json.write_text(json.dumps({"t": [blocker]}), encoding="utf-8")
    experiment = tmp_path / "experiment"
    experiment.mkdir()
    events = []
    monkeypatch.setattr(main, "experiment_dir", experiment)
    monkeypatch.setattr(
        main, "experiment_logger",
        SimpleNamespace(project_name="run_all_fuzzer", run_id="r", log_event=lambda *a, **k: events.append((a, k))),
    )
    monkeypatch.setattr(
        main, "_live_revalidate_blocker_before_classify",
        lambda **kw: {"success": True, "branch_line_reached": True, "blocked_side_line_reached": False,
                      "branch_hit_count": 1, "blocked_side_hit_count": 0},
    )
    monkeypatch.setattr(main, "classify_blocker", classifier)
    monkeypatch.setattr(main.oss_fuzz, "invalidate_project_build_state", lambda *a, **k: True)
    main.run_blocker_pipeline(
        project_name="demo", llm_backend="vertexai", model_name="m",
        blocker_json_path=blocker_json, blocker_record=blocker,
    )
    lines = (experiment / "blocker_attempts.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    return json.loads(lines[0]), events


def test_attempt_record_carries_new_fields_and_keeps_legacy_ones(monkeypatch, tmp_path):
    def classifier(args, execute_pipeline):
        return {
            "success": True, "attempt_result": "success", "dependency_result": "Input Dependent",
            "pipeline_returncode": 0, "pipeline_methods": ["llm_seed_generator"],
            "context_collection_seconds": 4.0, "classification_seconds": 12.5, "solver_seconds": 480.25,
            "pipeline_output": {"parsed_output": {
                "success": True, "success_stage": "symcc_generated_harness",
                "output_dir": "o", "summary_path": "s",
                "solved_by": "harness_baseline",
                "solved_by_evidence": {"stop_reason": "baseline_already_reached"},
                "stage_timings": {"llm_seed_generator": 100.0},
            }},
        }

    record, _ = _run_pipeline_with_classifier(monkeypatch, tmp_path, classifier)
    assert LEGACY_KEYS <= set(record)
    assert NEW_KEYS <= set(record)
    assert record["solved_by"] == "harness_baseline"
    assert record["stage_timings"] == {"llm_seed_generator": 100.0}
    assert (record["classification_seconds"], record["solver_seconds"]) == (12.5, 480.25)
    assert record["pipeline_success_stage"] == "symcc_generated_harness"


def test_attempt_record_new_fields_none_for_old_solver_output(monkeypatch, tmp_path):
    def classifier(args, execute_pipeline):
        return {
            "success": False, "attempt_result": "failed", "dependency_result": "Input Independent",
            "pipeline_returncode": 4, "pipeline_methods": [],
            "pipeline_output": {"parsed_output": {"success": False, "failure_stage": "dedicated_generation"}},
        }

    record, _ = _run_pipeline_with_classifier(monkeypatch, tmp_path, classifier)
    assert LEGACY_KEYS <= set(record) and NEW_KEYS <= set(record)
    assert all(record[key] is None for key in NEW_KEYS)


def test_classification_failure_branch_keeps_fields_present(monkeypatch, tmp_path):
    def classifier(args, execute_pipeline):
        raise RuntimeError("boom")

    record, events = _run_pipeline_with_classifier(monkeypatch, tmp_path, classifier)
    assert record["pipeline_failure_stage"] == "classification"
    assert NEW_KEYS <= set(record)
    # No solver ran, so every solver-derived field stays null ...
    assert all(record[key] is None for key in NEW_KEYS - {"observability"})
    # ... but the failed classification itself is now explained (batch A, O2) and stamped (O1).
    assert record["observability"]["failure"]["stage"] == "classification"
    assert record["observability"]["failure"]["kind"] == "classification_failed"
    assert "boom" in record["observability"]["failure"]["detail"]
    assert record["observability"]["code"]["model"] == "m" and "git_commit" in record["observability"]["code"]


# --- Batch A (1115/observability_plan.md): failure reason, digest, size cap, progress file ---------------

import subprocess  # noqa: E402
import sys  # noqa: E402
import textwrap  # noqa: E402

from blocker_process.dependent import input_dependent_solver as dep_solver  # noqa: E402
from blocker_process.solver_observability import (  # noqa: E402
    SeedgenTimeline,
    attach_observability,
    build_dependent_digest,
    cap_observability,
    cap_text,
    classify_dependent_failure,
    classify_independent_failure,
    code_stamp,
    git_state,
    latest_progress,
    write_progress,
)


def _dep(stage, payload, **extra):
    return {"success": False, "failure_stage": stage, "stages": {stage: payload}, **extra}


@pytest.mark.parametrize(
    "stage, payload, kind",
    [
        ("symcc_harness_generation", {"success": False, "failure_kind": "llm_timeout", "message": "exceeded 300 seconds"}, "llm_timeout"),
        ("symcc_harness_generation", {"success": False, "validation_status": "validation_failed",
                                      "error": "Generated harness failed syntax_invalid: /x/y.cc\n  \"tomlplusplus/toml.hpp\" 1 error generated.\n"
                                               "fatal error: 'tomlplusplus/toml.hpp' file not found"}, "include_not_found"),
        ("symcc_harness_generation", {"success": False, "validation_status": "validation_failed", "error": "something odd"}, "harness_invalid"),
        ("symcc_harness_generation", {"success": False, "attempt_result": "llm_error", "error": "Empty LLM response."}, "llm_error"),
        ("symcc_harness_fidelity_preflight", {"success": False, "failure_kind": "harness_seed_incompatible"}, "preflight_incompatible"),
        ("symcc_harness_fidelity_preflight", {"success": False, "fidelity_preflight": {"failure_kind": "harness_fidelity_unknown"}}, "preflight_unknown"),
        ("symcc_harness_fidelity_preflight", {"success": False, "fidelity_preflight": {"failure_kind": "symcc_no_new_outputs",
                                              "output": "Traceback...\nFileNotFoundError: Required tool not found: clang"}}, "tool_missing"),
        ("symcc_generated_harness", {"success": False, "symcc": {"failure_kind": "coverage_no_blocked_side", "output": "No seed reached"}}, "no_flip"),
        ("symcc_generated_harness", {"success": False, "symcc": {"failure_kind": "symcc_no_new_outputs",
                                      "output": "File \"x.py\", line 1\n    raise ValueError(f\"Unsupported source extension for {path}\")\n"
                                                "ValueError: Unsupported source extension for /a/b/path.inl"}}, "unsupported_source_ext"),
        ("symcc_generated_harness", {"success": False, "symcc": {"failure_kind": "symcc_no_new_outputs", "output": "",
                                      "exploration": {"stop_reason": "candidate_eval_budget_exhausted",
                                                      "outcome_counts": {"blocked_side": 0, "branch": 5}}}}, "no_flip"),
        ("symcc_generated_harness", {"success": False, "symcc": {"failure_kind": "oracle_unavailable"}}, "oracle_unavailable"),
        ("symcc_generated_harness", {"success": False, "symcc": {"failure_kind": "missing_link_symbol"}}, "build_error"),
        ("llm_seed_generator", {"success": False, "failure_kind": "llm_timeout"}, "llm_timeout"),
        ("llm_seed_generator", {"success": False, "generator_terminal_reason": "seed_budget_exceeded"}, "seed_budget_exceeded"),
        ("solver_dispatch", {}, "dispatch_error"),
        ("symcc_generated_harness", {"success": False, "symcc": {"failure_kind": "weird", "output": "all quiet"}}, "unknown"),
    ],
)
def test_dependent_failure_kind_table(stage, payload, kind):
    got = classify_dependent_failure(_dep(stage, payload))
    assert got["kind"] == kind
    assert got["stage"] == stage
    assert len(got["detail"]) <= 200


def test_failure_detail_is_the_real_error_fragment_not_a_path():
    got = classify_dependent_failure(_dep("symcc_harness_generation", {
        "success": False,
        "error": "Generated harness failed syntax_invalid: experiments/x/y.cc:3:10: fatal error: 'tomlplusplus/toml.hpp' file not found",
    }))
    assert got["detail"] == "'tomlplusplus/toml.hpp' file not found"
    inl = classify_dependent_failure(_dep("symcc_generated_harness", {"symcc": {"failure_kind": "symcc_no_new_outputs", "output":
        "    raise ValueError(f\"Unsupported source extension for {path}\")\nValueError: Unsupported source extension for /a/p.inl"}}))
    assert inl["detail"].startswith("ValueError: Unsupported source extension for /a/p.inl")


def test_failure_is_none_on_success_and_retryable_flags():
    assert classify_dependent_failure({"success": True}) is None
    assert classify_independent_failure({"success": True}) is None
    assert classify_dependent_failure(_dep("llm_seed_generator", {"failure_kind": "llm_timeout"}))["retryable"] is True
    assert classify_dependent_failure(_dep("symcc_generated_harness", {"symcc": {"failure_kind": "coverage_no_blocked_side"}}))["retryable"] is False


def test_independent_failure_kinds():
    flip = {"success": False, "failure_stage": "dedicated_generation",
            "iterations": [{"build": {"success": True}, "target_path": "t.cc", "runtime_diagnosis": "predicate_state_failure",
                            "evaluation": {"success": True, "branch_hit_count": 5}}],
            "fallback_iterations": [{"build": {"success": True}, "target_path": "u.cc", "runtime_diagnosis": "route_failure",
                                     "evaluation": {"success": True, "branch_hit_count": 0}}]}
    got = classify_independent_failure(flip)
    assert got["kind"] == "no_flip" and "predicate_state_failure=1" in got["detail"] and "route_failure=1" in got["detail"]
    build = {"success": False, "iterations": [{"build": {"success": False}}, {"build": {"success": False}}]}
    assert classify_independent_failure(build)["kind"] == "build_error"
    assert classify_independent_failure({"success": False, "iterations": []})["kind"] == "unknown"


# Chronological labels for the 19 Dependent attempts since 2026-10-18 (checked by hand in 1115/dependent_cases.md).
_BACKFILL_LABELS = [
    "unsupported_source_ext", "llm_timeout", "include_not_found", "include_not_found", "include_not_found", None,
    "include_not_found", "no_flip", "no_flip", "preflight_incompatible", "no_flip", "llm_timeout", "no_flip",
    "llm_timeout", None, "llm_timeout", "no_flip", None, "no_flip",
]


def test_backfill_matches_hand_labelled_failures():
    rows = []
    for jsonl in sorted((REPO_ROOT / "experiments").glob("*/blocker_attempts.jsonl")):
        if jsonl.parent.name[:8] < "20261018":
            continue
        for line in jsonl.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("event") == "blocker_pipeline_result" and row.get("dependency_result") == "Input Dependent":
                rows.append(row)
    rows.sort(key=lambda r: r["timestamp"])
    summaries = [Path(r["pipeline_summary_path"]) for r in rows if r.get("pipeline_summary_path")]
    if len(rows) != len(_BACKFILL_LABELS) or not all(p.exists() for p in summaries) or len(summaries) != len(rows):
        pytest.skip("archived experiment artifacts are git-ignored / not complete on this machine")
    for row, expected in zip(rows, _BACKFILL_LABELS):
        got = classify_dependent_failure(json.loads(Path(row["pipeline_summary_path"]).read_text(encoding="utf-8")))
        assert (got["kind"] if got else None) == expected, row["branch_line_number"]


def test_cap_text_and_cap_observability():
    assert cap_text("a  b\n c", 50) == "a b c"
    assert len(cap_text("x" * 500)) == 200 and cap_text("x" * 500).endswith("…")
    big = {"schema": 2, "failure": {"kind": "no_flip", "detail": "d"},
           "seedgen": {"iterations": [{"i": n, "pad": "p" * 900} for n in range(10)]},
           "digest": {"iterations": [{"pad": "q" * 900} for _ in range(10)]}}
    capped = cap_observability(big, limit=3000)
    assert len(json.dumps(capped).encode()) <= 3000
    assert capped["truncated"] is True and capped["failure"]["kind"] == "no_flip"


def test_attach_observability_dependent_and_independent_shapes():
    class A:  # stands in for the solver's argparse namespace
        max_iterations, fuzz_seconds, symcc_wall_clock_budget_sec, label = 2, 15, 300, object()

    dep = _dep("symcc_generated_harness", {"success": False, "symcc": {"failure_kind": "coverage_no_blocked_side",
               "exploration": {"stop_reason": "candidate_eval_budget_exhausted", "generations_completed": 1,
                               "symcc_executions": 30, "candidate_evaluations": 200,
                               "outcome_counts": {"blocked_side": 0, "branch": 200}}}})
    dep["seedgen_timing"] = {"timed_out": False, "last_phase": "post_merge_eval_s", "iterations": [{"i": 1, "llm_s": 5.0}]}
    attach_observability(dep, "dependent", A())
    obs = dep["observability"]
    assert "seedgen_timing" not in dep and obs["schema"] == 2
    assert obs["code"]["solver"] == {"max_iterations": 2, "fuzz_seconds": 15, "symcc_wall_clock_budget_sec": 300}
    assert obs["failure"]["kind"] == "no_flip"
    assert obs["seedgen"]["iterations"][0]["llm_s"] == 5.0
    assert obs["digest"]["harness_attempts"] == [] or isinstance(obs["digest"]["harness_attempts"], list)
    ind = {"success": True, "success_stage": "baseline_evaluation", "baseline_evaluation": {"blocked_side_line_reached": True}}
    attach_observability(ind, "independent", A())
    assert ind["observability"]["failure"] is None
    assert ind["observability"]["digest"]["baseline"]["blocked_reached"] is True


def test_digest_reports_harness_attempt_and_probe():
    result = {"stages": {
        "llm_seed_generator": {"diagnosis_counts": {"no_branch_signal": 1}},
        "symcc_probe_original_target": {"symcc": {"exploration": {"stop_reason": "candidate_eval_budget_exhausted",
                                                                  "outcome_counts": {"branch": 7, "blocked_side": 0}}}},
        "symcc_harness_generation": {"success": True},
        "symcc_harness_fidelity_preflight": {"success": True},
        "libfuzzer_focused_pass": {"success": True},
        "symcc_generated_harness": {"symcc": {"failure_kind": "coverage_no_blocked_side",
                                              "exploration": {"stop_reason": "frontier_exhausted"}}},
    }}
    digest = build_dependent_digest(result)
    assert digest["probe"]["branch"] == 7 and digest["seedgen"]["diagnosis_counts"] == {"no_branch_signal": 1}
    attempt = digest["harness_attempts"][0]
    assert attempt["generation_ok"] and attempt["preflight_kind"] == "ok" and attempt["libfuzzer_ran"]
    assert attempt["symcc_failure_kind"] == "coverage_no_blocked_side"


def test_seedgen_timeline_records_phases_and_survives_exceptions(tmp_path):
    path = tmp_path / "progress.json"
    timeline = SeedgenTimeline(path)
    timeline.begin(1)
    assert timeline.call("llm_s", lambda x: x * 2, 21) == 42
    with pytest.raises(RuntimeError):
        timeline.call("validate_s", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    timeline.note(diagnosis="no_branch_signal", rep_count=3)
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["last_phase"] == "validate_s"
    assert set(saved["iterations"][0]) >= {"i", "llm_s", "validate_s", "diagnosis", "rep_count"}
    assert timeline.summary(timed_out=True)["timed_out"] is True
    assert SeedgenTimeline(None).summary()["iterations"] == []  # no path -> no file, no error


def test_killed_seed_generator_leaves_a_recoverable_progress_file(tmp_path):
    """Mirrors the real failure mode: the parent kills the child at the stage timeout."""
    root = tmp_path / "generator"
    out = root / "proj_blocker_seedgen_20260101_000000"
    out.mkdir(parents=True)
    child = tmp_path / "child.py"
    child.write_text(textwrap.dedent(f"""
        import sys, time
        sys.path.insert(0, {str(REPO_ROOT)!r})
        from pathlib import Path
        from blocker_process.solver_observability import SeedgenTimeline
        t = SeedgenTimeline(Path({str(out / "progress.json")!r}))
        t.begin(1); t.call("llm_s", time.sleep, 0.05); t.call("baseline_eval_s", time.sleep, 0.05)
        time.sleep(30)   # stuck in the next phase until the parent gives up
    """), encoding="utf-8")
    started = time.time()
    result = dep_solver.run_program([sys.executable, str(child)], timeout_sec=3, timeout_failure_kind="llm_timeout")
    assert result["timed_out"] is True and result["parsed_output"]["failure_kind"] == "llm_timeout"
    progress = latest_progress(root, since=started - 2)
    assert progress is not None and progress["last_phase"] == "baseline_eval_s"
    assert progress["iterations"][0]["i"] == 1 and "llm_s" in progress["iterations"][0]
    assert latest_progress(root, since=time.time() + 60) is None  # stale files are ignored
    write_progress(tmp_path / "nope" / "x.json", {"a": 1})  # unwritable path must not raise


def test_git_state_and_code_stamp():
    state = git_state(str(REPO_ROOT))
    if state["git_commit"] is None:
        pytest.skip("git unavailable")
    assert re.fullmatch(r"[0-9a-f]{7,}", state["git_commit"]) and isinstance(state["dirty"], bool)
    stamp = code_stamp(REPO_ROOT, "some-model")
    assert stamp["model"] == "some-model" and stamp["git_commit"] == state["git_commit"]


def test_main_fields_merge_code_stamp_and_classification_failure(monkeypatch):
    parsed = {"solved_by": None, "observability": {"schema": 2, "code": {"solver": {"max_iterations": 2}},
                                                    "failure": {"kind": "no_flip"}}}
    fields = _solver_observability_fields({"solver_seconds": 3.0}, parsed, model="gemini-x")
    assert fields["observability"]["code"]["model"] == "gemini-x"
    assert fields["observability"]["code"]["solver"] == {"max_iterations": 2}
    assert "git_commit" in fields["observability"]["code"]
    failed = _solver_observability_fields(None, None, model="gemini-x", classification_error=RuntimeError("Empty LLM response."))
    assert failed["observability"]["failure"]["kind"] == "llm_error"
    assert failed["observability"]["failure"]["stage"] == "classification"
    odd = _solver_observability_fields(None, None, model=None, classification_error="Could not auto-resolve source file")
    assert odd["observability"]["failure"]["kind"] == "classification_failed"
    none = _solver_observability_fields(None, None)
    assert none["observability"] is None
    json.dumps(failed)


def test_real_summaries_stay_within_size_budget():
    sizes = []
    for path in list((REPO_ROOT / "experiments").glob("*/blockers/*/symbolic_run/*/summary.json"))[:60]:
        result = json.loads(path.read_text(encoding="utf-8"))
        class _Args: max_iterations = 2
        attach_observability(result, "dependent", _Args())
        assert "error" not in result["observability"]
        sizes.append(len(json.dumps(result["observability"], ensure_ascii=False).encode("utf-8")))
    if not sizes:
        pytest.skip("archived experiment artifacts are not present on this machine")
    assert max(sizes) < 8000


# --- Batch B (1115/observability_plan.md): sub-condition counts, native-seed ledger, exploration progress ---

import shutil  # noqa: E402

from blocker_process.dependent import symcc_blocker_solver as sym  # noqa: E402
from blocker_process.dependent.symcc_blocker_solver import (  # noqa: E402
    CoverageResult,
    evaluate_native_seed_ledger,
    parse_branch_regions,
    region_outcomes,
    summarize_subconditions,
)

# Verbatim shape of `llvm-cov show -show-branches=count` output for `FUZX` on the positive control.
_LLVM_COV_REPORT = """\
    5|      1|int pc_check(const uint8_t *d, size_t n) {
    6|      1|    if (n < 4)
  ------------------
  |  Branch (6:9): [True: 0, False: 1]
  ------------------
    7|      0|        return 0;
    8|      1|    if (d[0] == 'F' && d[1] == 'U' && d[2] == 'Z' && d[3] == 'Z') {
  ------------------
  |  Branch (8:9): [True: 1, False: 0]
  |  Branch (8:24): [True: 1, False: 0]
  |  Branch (8:39): [True: 1, False: 0]
  |  Branch (8:54): [True: 0, False: 1]
  |  Branch (8:60): [Folded - Ignored]
  ------------------
    9|      0|        return 1; /* blocked side */
   10|      1|    while (x) { y(); }
  ------------------
  |  Branch (10:11): [True: 1.2k, False: 3M]
  ------------------
"""


def test_parse_branch_regions_reads_each_subcondition_of_the_target_line_only():
    assert parse_branch_regions(_LLVM_COV_REPORT, 8) == [(9, 1, 0), (24, 1, 0), (39, 1, 0), (54, 0, 1)]
    assert parse_branch_regions(_LLVM_COV_REPORT, 6) == [(9, 0, 1)]
    assert parse_branch_regions(_LLVM_COV_REPORT, 10) == [(11, 1200, 3_000_000)]  # human-readable counts
    assert parse_branch_regions(_LLVM_COV_REPORT, 9) == []
    assert parse_branch_regions("", 8) == []


def test_region_outcomes_are_polarity_free():
    assert region_outcomes([]) == frozenset()
    assert region_outcomes([(9, 1, 0), (24, 1, 0), (39, 1, 0), (54, 0, 1)]) == {"9:T", "24:T", "39:T", "54:F"}
    assert region_outcomes([(9, 3, 4)]) == {"9:T", "9:F"}  # both outcomes seen
    assert region_outcomes([(9, 0, 0)]) == frozenset()     # never evaluated


def _cov(regions, blocked=0):
    return CoverageResult(seed=Path("s"), branch_hit_count_raw="1", blocked_side_hit_count_raw=str(blocked),
                          branch_hit_count=1, blocked_side_hit_count=blocked, blocked_side_line_reached=blocked > 0,
                          regions=tuple(regions))


def test_coverage_result_without_regions_still_constructs():
    legacy = CoverageResult(seed=Path("s"), branch_hit_count_raw="0", blocked_side_hit_count_raw="0",
                            branch_hit_count=0, blocked_side_hit_count=0, blocked_side_line_reached=False)
    assert legacy.regions == ()


def test_summarize_subconditions_reports_new_outcomes_beyond_the_starting_seeds():
    # Baseline seeds got through the first three operands but failed the 4th (FUZX-like).
    baseline = [_cov([(9, 1, 0), (24, 1, 0), (39, 1, 0), (54, 0, 1)])]
    never_ran = _cov([(9, 0, 0), (24, 0, 0), (39, 0, 0), (54, 0, 0)])
    never_ran.branch_hit_count = 0  # llvm-cov prints all-zero regions for runs that skipped the line
    candidates = [
        SimpleNamespace(coverage=_cov([(9, 1, 0), (24, 1, 0), (39, 1, 0), (54, 0, 1)]), seed=Path("same")),  # nothing new
        SimpleNamespace(coverage=_cov([(9, 0, 1), (24, 0, 0), (39, 0, 0), (54, 0, 0)]), seed=Path("a")),     # new: 9:F
        SimpleNamespace(coverage=_cov([(9, 1, 0), (24, 1, 0), (39, 1, 0), (54, 1, 0)], blocked=2), seed=Path("c")),  # new: 54:T
        SimpleNamespace(coverage=never_ran, seed=Path("e")),
        SimpleNamespace(coverage=None, seed=Path("d")),
    ]
    got = summarize_subconditions(baseline, candidates)
    assert got["regions"] == 4 and got["columns"] == [9, 24, 39, 54]
    assert got["baseline"] == {"seeds": 1, "reached_branch": 1, "outcomes": ["24:T", "39:T", "54:F", "9:T"]}
    assert got["candidates"] == {"with_regions": 4, "reached_branch": 3, "not_reached": 1, "progressed": 2,
                                 "max_novel": 1, "novel_histogram": {"0": 1, "1": 2}}
    assert got["outcome_coverage"] == {"possible": 8, "baseline": 4, "after": 6}
    assert summarize_subconditions([], []) is None
    assert summarize_subconditions([_cov([])], [SimpleNamespace(coverage=_cov([]), seed=Path("x"))]) is None


def test_a_blocked_side_reached_through_a_false_outcome_still_counts_as_progress():
    """lcms 1590: `if (v == NULL)` has one region and the blocked side needs it to be *false*."""
    baseline = [_cov([(9, 1, 0)])]                       # every starting seed took the NULL branch
    candidate = SimpleNamespace(coverage=_cov([(9, 0, 1)], blocked=1), seed=Path("n"))
    got = summarize_subconditions(baseline, [candidate])
    assert got["candidates"]["progressed"] == 1 and got["outcome_coverage"] == {"possible": 2, "baseline": 1, "after": 2}


def test_native_seed_ledger_measures_only_native_seeds_and_survives_errors(tmp_path, monkeypatch):
    native_dir = tmp_path / sym.NATIVE_SEED_DIRNAME
    native_dir.mkdir()
    other_dir = tmp_path / "corpus"
    other_dir.mkdir()
    good, bad, third = native_dir / "a.bin", native_dir / "b.bin", native_dir / "c.bin"
    original = other_dir / "orig.bin"
    for path, data in ((good, b"1234"), (bad, b"12"), (third, b"123"), (original, b"zz")):
        path.write_bytes(data)
    measured = []

    def fake(**kwargs):
        measured.append(kwargs["seed_path"].name)
        if kwargs["seed_path"] == bad:
            raise RuntimeError("llvm-cov failed\nfor b.bin")
        reached = kwargs["seed_path"] == good
        return _cov([(9, 1, 0), (24, 1 if reached else 0, 0 if reached else 1)], blocked=3 if reached else 0)

    monkeypatch.setattr(sym, "evaluate_seed_with_coverage", fake)
    common = dict(coverage_bin=Path("b"), branch_source=Path("s"), coverage_source=None, branch_line=8,
                  blocked_side_line=9, target_args="", input_mode="file", timeout_sec=5,
                  coverage_dir=tmp_path / "cov", keep_report=False, llvm_profdata="p", llvm_cov="c")
    ledger = evaluate_native_seed_ledger(seeds=[original, good, bad, third], **common)
    assert measured == ["a.bin", "b.bin", "c.bin"]  # the original-corpus seed is not part of the ledger
    assert (ledger["n"], ledger["measured"], ledger["branch"], ledger["blocked"]) == (3, 2, 2, 1)
    assert ledger["outcomes"] == ["24:F", "24:T", "9:T"]
    by_name = {entry["name"]: entry for entry in ledger["seeds"]}
    assert by_name["a.bin"]["blocked"] == 3 and by_name["a.bin"]["outcomes"] == ["24:T", "9:T"]
    assert "llvm-cov failed for b.bin" in by_name["b.bin"]["error"] and "\n" not in by_name["b.bin"]["error"]
    assert evaluate_native_seed_ledger(seeds=[original], **common) is None
    many = [native_dir / f"s{i}.bin" for i in range(20)]
    for path in many:
        path.write_bytes(b"x")
    assert evaluate_native_seed_ledger(seeds=many, **common)["n"] == sym.MAX_NATIVE_LEDGER_SEEDS


def test_digest_carries_native_seed_ledger_and_subcondition_summary():
    ledger = {"n": 3, "measured": 3, "branch": 0, "blocked": 0, "outcomes": [],
              "seeds": [{"name": f"n{i}.bin", "size": 100 + i, "branch": 0, "blocked": 0, "outcomes": [], "regions": [[1, 0, 0]]}
                        for i in range(3)]}
    sub = {"regions": 4, "columns": [9, 24, 39, 54], "baseline": {"seeds": 1, "reached_branch": 1, "outcomes": ["9:T"]},
           "candidates": {"with_regions": 5, "reached_branch": 5, "not_reached": 0, "progressed": 1, "max_novel": 1, "novel_histogram": {"0": 4, "1": 1}},
           "outcome_coverage": {"possible": 8, "baseline": 1, "after": 2}}
    result = {"stages": {
        "symcc_harness_generation": {"success": True},
        "symcc_harness_fidelity_preflight": {"success": True, "harness_fidelity": {"status": "compatible", "native_seed_ledger": ledger}},
        "symcc_generated_harness": {"symcc": {"failure_kind": "coverage_no_blocked_side",
                                              "exploration": {"stop_reason": "candidate_eval_budget_exhausted", "subcondition": sub}}},
    }}
    attempt = build_dependent_digest(result)["harness_attempts"][0]
    assert attempt["native_seeds"]["n"] == 3 and attempt["native_seeds"]["branch"] == 0
    assert attempt["native_seeds"]["seeds"][0] == {"name": "n0.bin", "size": 100, "branch": 0, "blocked": 0, "outcomes": []}
    assert attempt["symcc"]["subcondition"]["candidates"]["progressed"] == 1
    assert build_dependent_digest({"stages": {}})["harness_attempts"] == []


@pytest.mark.skipif(not (shutil.which("clang-14") and shutil.which("llvm-cov-14") and shutil.which("llvm-profdata-14")),
                    reason="clang-14 / llvm-cov-14 not installed")
def test_real_coverage_binary_reports_the_stuck_subcondition(tmp_path):
    """End to end with the real LLVM tools: the `FUZX` positive control sticks at the 4th sub-condition."""
    source = tmp_path / "lib.c"
    source.write_text(
        "#include <stddef.h>\n#include <stdint.h>\n#include <stdio.h>\n#include <stdlib.h>\n"
        "int pc_check(const uint8_t *d, size_t n) {\n"                                       # 5
        "    if (n < 4) return 0;\n"                                                          # 6
        "    if (d[0] == 'F' && d[1] == 'U' && d[2] == 'Z' && d[3] == 'Z') {\n"              # 7  <- branch line
        "        return 1;\n"                                                                 # 8  <- blocked side
        "    }\n    return 0;\n}\n"
        "int main(int argc, char **argv) {\n"
        "    static uint8_t buf[64]; FILE *f = fopen(argv[1], \"rb\"); if (!f) return 2;\n"
        "    size_t n = fread(buf, 1, sizeof buf, f); fclose(f); return pc_check(buf, n) ? 1 : 0;\n}\n",
        encoding="utf-8",
    )
    binary = tmp_path / "pc"
    subprocess.run(["clang-14", "-O0", "-fprofile-instr-generate", "-fcoverage-mapping", str(source), "-o", str(binary)],
                   check=True, capture_output=True)
    results = {}
    for name, data in (("fuzx", b"FUZX"), ("fuzz", b"FUZZ"), ("short", b"FU")):
        seed = tmp_path / f"{name}.bin"
        seed.write_bytes(data)
        results[name] = sym.evaluate_seed_with_coverage(
            coverage_bin=binary, branch_source=source, coverage_source=None, branch_line=7, blocked_side_line=8,
            seed_path=seed, target_args="@@", input_mode="arg", timeout_sec=10,
            coverage_dir=tmp_path / f"cov_{name}", keep_report=False,
            llvm_profdata=shutil.which("llvm-profdata-14"), llvm_cov=shutil.which("llvm-cov-14"),
        )
    assert [region[0] for region in results["fuzx"].regions] == [9, 24, 39, 54]
    assert region_outcomes(results["fuzx"].regions) == {"9:T", "24:T", "39:T", "54:F"}
    assert results["fuzx"].blocked_side_hit_count == 0
    assert region_outcomes(results["fuzz"].regions) == {"9:T", "24:T", "39:T", "54:T"} and results["fuzz"].blocked_side_line_reached
    # A run that never executed the line still gets its regions listed, all zero: no outcome may be inferred from it.
    assert results["short"].branch_hit_count == 0 and region_outcomes(results["short"].regions) == frozenset()
