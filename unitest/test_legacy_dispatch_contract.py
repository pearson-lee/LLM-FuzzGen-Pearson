"""Pin what the legacy engine returns, forwards and records for one blocker.

`main.py` will switch between the legacy and the new engine at the single
`classify_blocker` call, so both sides of that call are fixed here.
"""

import argparse
import json
from types import SimpleNamespace

import pytest

import main
from blocker_process import blocker_classifier
from llm_interface import llm_client

SOLVER_OUTPUT = {
    "success": True,
    "attempt_result": "success",
    "success_stage": "dedicated_generation",
    "failure_stage": None,
    "output_dir": "/out/solver",
    "summary_path": "/out/solver/summary.json",
    "pipeline_methods": ["dedicated_generation"],
}

CLASSIFIER_KEYS = {
    "prompt",
    "response_text",
    "parsed_result",
    "dependency_result",
    "reason",
    "pipeline_returncode",
    "pipeline_output",
    "pipeline_methods",
    "attempt_result",
}

PIPELINE_RESULT_KEYS = {
    "success",
    "attempt_result",
    "reason",
    "dependency_result",
    "pipeline_methods",
    "pipeline_success",
    "pipeline_success_stage",
    "pipeline_failure_stage",
    "pipeline_returncode",
    "triage_result",
    "classify_elapsed_seconds",
    "pipeline_elapsed_seconds",
    "live_revalidation",
}

# The 45 fields present in every past blocker_pipeline_result record.
ATTEMPT_RECORD_KEYS = {
    "timestamp",
    "run_id",
    "project",
    "event",
    "success",
    "attempt_result",
    "dependency_result",
    "target_name",
    "function_name",
    "branch_line_number",
    "blocked_side_line_number",
    "pipeline_methods",
    "pipeline_returncode",
    "pipeline_success",
    "pipeline_success_stage",
    "pipeline_failure_stage",
    "classify_elapsed_seconds",
    "pipeline_elapsed_seconds",
    "pipeline_output_dir",
    "pipeline_summary_path",
    "reason",
    "analysis_trace",
}


def _classifier_args(tmp_path, **overrides) -> argparse.Namespace:
    values = dict(
        backend="vertexai",
        model="model-under-test",
        project_name="demo",
        function_name="demo_parse",
        branch_line_number="19",
        blocked_side_line_number="20",
        source_file="/work/demo.c",
        source_api_file="/src/demo/demo.c",
        fuzz_file="/work/llm_fuzzgen_demo.c",
        target_name="llm_fuzzgen_demo",
        header_file=None,
        language="c",
        blocker_line_code="if (magic == DEMO_MAGIC) {",
        blocked_side_line_code="ctx->mode = DEMO_MODE_EXTENDED;",
        max_iterations=3,
        fuzz_seconds=15,
        llm_seed_stage_timeout_sec=900,
        output_root=str(tmp_path / "blocker"),
        log_dir=None,
    )
    values.update(overrides)
    return argparse.Namespace(**values)


@pytest.fixture
def dispatched(monkeypatch):
    """Run the classifier with a scripted model and capture the solver command."""
    calls = []

    def run(args, dependency):
        class FakeLLM:
            def __init__(self, **kwargs):
                pass

            def generate(self, prompt, thread_id=None):
                return json.dumps(
                    {
                        "analysis_trace": ["traced the magic value"],
                        "classification": {"dependency": dependency},
                        "reason": "scripted",
                    }
                )

        def fake_run_program(script, extra_args=None):
            calls.append((script.relative_to(blocker_classifier.MODULE_ROOT).as_posix(), extra_args))
            return {"returncode": 0, "stdout": "", "stderr": "", "parsed_output": dict(SOLVER_OUTPUT)}

        monkeypatch.setattr(llm_client, "LLMClient", FakeLLM)
        monkeypatch.setattr(blocker_classifier, "run_program", fake_run_program)
        for step in (
            "apply_blocker_payload",
            "auto_resolve_context_files",
            "auto_collect_callpath_context",
            "enrich_classification_args",
        ):
            monkeypatch.setattr(blocker_classifier, step, lambda value: value)
        monkeypatch.setattr(blocker_classifier, "log_collection_status", lambda value: None)
        return blocker_classifier.classify_blocker(args, execute_pipeline=True), calls

    return run


COMMON_SOLVER_ARGS = [
    "--backend", "vertexai",
    "--project-name", "demo",
    "--function-name", "demo_parse",
    "--branch-line-number", "19",
    "--blocked-side-line-number", "20",
    "--source-file", "/work/demo.c",
    "--fuzz-file", "/work/llm_fuzzgen_demo.c",
    "--source-api-file", "/src/demo/demo.c",
    "--target-name", "llm_fuzzgen_demo",
    "--model", "model-under-test",
    "--language", "c",
    "--max-iterations", "3",
    "--fuzz-seconds", "15",
]  # fmt: skip


def test_input_dependent_blocker_goes_to_the_dependent_solver(dispatched, tmp_path):
    result, calls = dispatched(_classifier_args(tmp_path), "Input Dependent")

    assert set(result) == CLASSIFIER_KEYS
    assert result["dependency_result"] == "Input Dependent"
    assert result["attempt_result"] == "success"
    assert result["pipeline_output"]["parsed_output"] == SOLVER_OUTPUT
    assert calls == [
        (
            "dependent/input_dependent_solver.py",
            [
                *COMMON_SOLVER_ARGS,
                "--llm-seed-stage-timeout-sec", "900",
                "--output-root", str(tmp_path / "blocker"),
            ],
        )
    ]  # fmt: skip


def test_input_independent_blocker_goes_to_the_independent_solver(dispatched, tmp_path):
    result, calls = dispatched(_classifier_args(tmp_path), "Input Independent")

    assert set(result) == CLASSIFIER_KEYS
    assert result["dependency_result"] == "Input Independent"
    assert calls == [
        (
            "independent/input_independent_solver.py",
            [
                *COMMON_SOLVER_ARGS,
                "--blocker-line-code", "if (magic == DEMO_MAGIC) {",
                "--blocked-side-line-code", "ctx->mode = DEMO_MODE_EXTENDED;",
                "--output-root", str(tmp_path / "blocker" / "independent_target"),
            ],
        )
    ]  # fmt: skip


def _run_pipeline(monkeypatch, tmp_path, classifier):
    blocker = {
        "function_name": "demo_parse",
        "source_file": "/src/demo/demo.c",
        "branch_line_number": "19",
        "blocked_side_line_number": "20",
        "best_target": "llm_fuzzgen_demo",
    }
    blocker_json = tmp_path / "branch-blockers.json"
    blocker_json.write_text(json.dumps({"llm_fuzzgen_demo": [blocker]}), encoding="utf-8")
    experiment = tmp_path / "experiment"
    experiment.mkdir()
    monkeypatch.setattr(main, "experiment_dir", experiment)
    monkeypatch.setattr(
        main,
        "experiment_logger",
        SimpleNamespace(project_name="run_all_fuzzer", run_id="run", log_event=lambda *a, **k: None),
    )
    monkeypatch.setattr(
        main,
        "_live_revalidate_blocker_before_classify",
        lambda **kwargs: {
            "success": True,
            "branch_line_reached": True,
            "blocked_side_line_reached": False,
            "branch_hit_count": 128,
            "blocked_side_hit_count": 0,
        },
    )
    monkeypatch.setattr(main.oss_fuzz, "invalidate_project_build_state", lambda *a, **k: True)
    monkeypatch.setattr(main, "classify_blocker", classifier)

    result = main.run_blocker_pipeline(
        project_name="demo",
        llm_backend="vertexai",
        model_name="model-under-test",
        blocker_json_path=blocker_json,
        blocker_record=blocker,
    )
    lines = (experiment / "blocker_attempts.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    return result, json.loads(lines[0])


def test_finished_attempt_keeps_its_result_and_record_fields(monkeypatch, tmp_path):
    def classifier(args, execute_pipeline):
        assert execute_pipeline is True
        return {
            "dependency_result": "Input Independent",
            "reason": "scripted",
            "parsed_result": {"analysis_trace": ["traced the magic value"]},
            "pipeline_returncode": 0,
            "pipeline_methods": ["dedicated_generation"],
            "attempt_result": "success",
            "pipeline_output": {"parsed_output": dict(SOLVER_OUTPUT)},
        }

    result, record = _run_pipeline(monkeypatch, tmp_path, classifier)

    # Later changes may add fields, but must not drop or rename any of these.
    assert PIPELINE_RESULT_KEYS <= set(result)
    assert ATTEMPT_RECORD_KEYS <= set(record)
    assert len([key for key in record if key.startswith("triage_")]) == 23
    assert result["success"] is True
    assert record["event"] == "blocker_pipeline_result"
    assert record["project"] == "run_all_fuzzer"
    assert record["pipeline_success_stage"] == "dedicated_generation"
    assert record["pipeline_output_dir"] == "/out/solver"
    assert record["analysis_trace"] == ["traced the magic value"]


def test_classifier_exception_is_recorded_as_llm_error(monkeypatch, tmp_path):
    def classifier(args, execute_pipeline):
        raise RuntimeError("model unavailable")

    result, record = _run_pipeline(monkeypatch, tmp_path, classifier)

    assert result["success"] is False
    for outcome in (result, record):
        assert outcome["attempt_result"] == "llm_error"
        assert outcome["dependency_result"] == "Classification Failed"
        assert outcome["reason"] == "model unavailable"
    assert record["pipeline_failure_stage"] == "classification"
    assert main._should_persist_blocker_attempt(result) is False
