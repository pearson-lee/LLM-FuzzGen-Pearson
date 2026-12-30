import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import main
from blocker_process.agentic import engine
from blocker_process.agentic.case import Outcome, Verdict

REPO_ROOT = Path(__file__).resolve().parents[2]
LEGACY_KEYS = {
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
SHARED_RECORD_KEYS = {
    "engine",
    "model",
    "llm_calls",
    "input_tokens",
    "output_tokens",
    "max_call_input_tokens",
    "step_seconds",
    "solved_by",
}
AGENTIC_RECORD_KEYS = {
    "outcome_kind",
    "outcome_reason",
    "candidates_submitted",
    "furthest_check",
    "solved_at_call",
    "case_dir",
}
VERDICT = Verdict("Input Dependent", "bytes 0-3 of the input", "gdb shows the value", ("E1",))


def project_files(oss_fuzz):
    return sorted(path.name for path in (oss_fuzz.oss_fuzz_dir / "projects" / "demo").iterdir())


def leave_a_candidate(workspace):
    workspace.install(workspace.new_target_name("C1"), "int candidate;")


def scripted_agent(result):
    def run(args, case, records, workspace):
        leave_a_candidate(workspace)
        if isinstance(result, BaseException):
            raise result
        return result

    return run


# --- every way a case can end -------------------------------------------------


@pytest.mark.parametrize(
    "result, success, attempt_result, kind",
    [
        (Outcome("solved", "flipped", solved_by="main_agent"), True, "success", "solved"),
        (Outcome("solved", "flipped", solved_by="seed_probe"), True, "success", "solved"),
        (Outcome("unsolved", "call_limit"), False, "failed", "unsolved"),
        (Outcome("infeasible_claim", "constant is fixed"), False, "failed", "infeasible_claim"),
        (RuntimeError("model unavailable"), False, "pipeline_error", "interrupted"),
    ],
)
def test_each_ending_is_reported_and_leaves_nothing(
    oss_fuzz, blocker_args, monkeypatch, result, success, attempt_result, kind
):
    before = project_files(oss_fuzz)
    monkeypatch.setattr(engine, "run_main_agent", scripted_agent(result))
    output = engine.solve(blocker_args)

    assert LEGACY_KEYS <= set(output)
    assert output["success"] is success
    assert output["attempt_result"] == attempt_result
    assert output["dependency_result"] is None
    assert output["agentic"]["outcome_kind"] == kind
    assert (output["pipeline_returncode"] == 0) is success
    assert project_files(oss_fuzz) == before
    saved = json.loads((Path(output["agentic"]["case_dir"]) / "outcome.json").read_text(encoding="utf-8"))
    assert saved["kind"] == kind


@pytest.mark.parametrize("solver_success", [True, False])
def test_verdict_is_handed_over_after_candidates_are_gone(oss_fuzz, blocker_args, monkeypatch, solver_success):
    before = project_files(oss_fuzz)
    seen = {}

    def hand_off(args, case, verdict):
        seen.update(files=project_files(oss_fuzz), verdict=verdict, harness=case.original_harness)
        parsed = {"success": solver_success, "attempt_result": "success" if solver_success else "failed"}
        return {"returncode": int(not solver_success), "stdout": "", "stderr": "", "parsed_output": parsed}

    monkeypatch.setattr(engine, "run_main_agent", scripted_agent(VERDICT))
    monkeypatch.setattr(engine, "hand_off", hand_off)
    output = engine.solve(blocker_args)

    assert seen["files"] == before
    assert seen["verdict"] is VERDICT
    assert "LLVMFuzzerTestOneInput" in seen["harness"]
    assert output["success"] is solver_success
    assert output["dependency_result"] == "Input Dependent"
    assert output["pipeline_methods"][0] == "main_agent" and len(output["pipeline_methods"]) > 1
    assert output["agentic"]["outcome_kind"] == "handed_off"
    assert output["agentic"]["solved_by"] == ("legacy_solver" if solver_success else None)


def test_interrupt_cleans_up_and_still_stops_the_program(oss_fuzz, blocker_args, monkeypatch):
    before = project_files(oss_fuzz)
    monkeypatch.setattr(engine, "run_main_agent", scripted_agent(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        engine.solve(blocker_args)
    assert project_files(oss_fuzz) == before
    saved = json.loads((Path(blocker_args.output_root) / "agentic" / "outcome.json").read_text(encoding="utf-8"))
    assert saved["kind"] == "interrupted"


def test_missing_original_harness_is_an_error_not_a_failed_attempt(oss_fuzz, blocker_args, monkeypatch):
    blocker_args.fuzz_file = None
    monkeypatch.setattr(engine, "resolve_fuzz_target_path", lambda *args: None)
    output = engine.solve(blocker_args)
    assert output["attempt_result"] == "pipeline_error"
    assert "harness" in output["reason"]


# --- the switch in main.py ----------------------------------------------------

BLOCKER = {
    "function_name": "demo_parse",
    "source_file": "/src/demo/demo.c",
    "branch_line_number": "19",
    "blocked_side_line_number": "20",
    "best_target": "llm_fuzzgen_demo",
}


@pytest.fixture
def run_pipeline(monkeypatch, tmp_path):
    def run(revalidation=None, **kwargs):
        blocker_json = tmp_path / "branch-blockers.json"
        blocker_json.write_text(json.dumps({"llm_fuzzgen_demo": [BLOCKER]}), encoding="utf-8")
        experiment = tmp_path / "experiment"
        experiment.mkdir()
        logger = SimpleNamespace(project_name="run_all_fuzzer", run_id="run", log_event=lambda *a, **k: None)
        monkeypatch.setattr(main, "experiment_dir", experiment)
        monkeypatch.setattr(main, "experiment_logger", logger)
        state = {"success": True, "branch_line_reached": True, "blocked_side_line_reached": False}
        monkeypatch.setattr(
            main, "_live_revalidate_blocker_before_classify", lambda **_: {**state, **(revalidation or {})}
        )
        monkeypatch.setattr(main.oss_fuzz, "invalidate_project_build_state", lambda *a, **k: True)
        result = main.run_blocker_pipeline(
            project_name="demo",
            llm_backend="vertexai",
            model_name="model-under-test",
            blocker_json_path=blocker_json,
            blocker_record=BLOCKER,
            **kwargs,
        )
        attempts = experiment / "blocker_attempts.jsonl"
        lines = attempts.read_text(encoding="utf-8").splitlines() if attempts.exists() else []
        return result, [json.loads(line) for line in lines]

    return run


def forbidden(*args, **kwargs):
    raise AssertionError("the other engine must not run")


def legacy_result(args, execute_pipeline):
    return {
        "dependency_result": "Input Independent",
        "reason": "scripted",
        "pipeline_returncode": 0,
        "pipeline_methods": ["dedicated_generation"],
        "attempt_result": "success",
        "pipeline_output": {"parsed_output": {"success": True}, "elapsed_seconds": 0.0},
    }


def test_legacy_is_the_default_and_records_the_shared_fields(run_pipeline, monkeypatch):
    monkeypatch.setattr(engine, "solve", forbidden)
    monkeypatch.setattr(main, "classify_blocker", legacy_result)
    result, (record,) = run_pipeline()
    assert result["success"] is True
    assert SHARED_RECORD_KEYS <= set(record)
    assert not AGENTIC_RECORD_KEYS & set(record)
    assert record["engine"] == "legacy"
    assert record["solved_by"] == "legacy_solver"
    assert record["model"] == "model-under-test"
    assert record["llm_calls"] is None
    assert set(record["step_seconds"]) == {"classify", "solve"}


def test_legacy_error_is_recorded_with_the_shared_fields(run_pipeline, monkeypatch):
    def broken(args, execute_pipeline):
        raise RuntimeError("model unavailable")

    monkeypatch.setattr(main, "classify_blocker", broken)
    _, (record,) = run_pipeline()
    assert SHARED_RECORD_KEYS <= set(record)
    assert record["solved_by"] is None


def test_agentic_engine_skips_the_classifier_and_returns_the_same_fields(run_pipeline, monkeypatch, oss_fuzz):
    monkeypatch.setattr(main, "classify_blocker", legacy_result)
    legacy, _ = run_pipeline()
    # A second experiment directory for the second run.
    (main.experiment_dir).rename(main.experiment_dir.with_name("experiment-legacy"))

    harness = oss_fuzz.oss_fuzz_dir / "projects" / "demo" / "llm_fuzzgen_demo.c"
    monkeypatch.setattr(main, "classify_blocker", forbidden)
    monkeypatch.setattr(engine, "resolve_fuzz_target_path", lambda *args: str(harness))
    monkeypatch.setattr(
        engine, "run_main_agent", scripted_agent(Outcome("solved", "flipped", solved_by="main_agent"))
    )
    agentic, (record,) = run_pipeline(blocker_engine="agentic")
    assert set(agentic) == set(legacy)
    assert agentic["success"] is True
    assert SHARED_RECORD_KEYS | AGENTIC_RECORD_KEYS <= set(record)
    assert record["engine"] == "agentic"
    assert record["solved_by"] == "main_agent"


@pytest.mark.parametrize("engine_name", ["legacy", "agentic"])
@pytest.mark.parametrize("state", [{"blocked_side_line_reached": True}, {"branch_line_reached": False}])
def test_no_solving_when_already_flipped_or_not_reached(run_pipeline, monkeypatch, engine_name, state):
    monkeypatch.setattr(engine, "solve", forbidden)
    monkeypatch.setattr(main, "classify_blocker", forbidden)
    result, _ = run_pipeline(revalidation=state, blocker_engine=engine_name)
    assert result["success"] is False
    assert result["attempt_result"] == "skipped"
    assert result["reason"]


def parse(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["main.py", *argv])
    return main._parse_args()


@pytest.mark.parametrize("command", [("run_all_fuzzer",), ("run_blocker_once", "demo")])
def test_command_line_switch(monkeypatch, capsys, command):
    assert parse(monkeypatch, *command).blocker_engine == "legacy"
    assert parse(monkeypatch, *command, "--blocker-engine", "agentic").blocker_engine == "agentic"
    assert parse(monkeypatch, *command, "--enable-blocker-triage").enable_blocker_triage is True
    with pytest.raises(SystemExit):
        parse(monkeypatch, *command, "--blocker-engine", "agentic", "--enable-blocker-triage")
    assert "--enable-blocker-triage" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["run_all_fuzzer", "run_blocker_once"])
def test_the_choice_reaches_the_pipeline(monkeypatch, tmp_path, command):
    """Many positional arguments sit in between, so follow the value all the way down."""
    seen = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(main, "LLMClient", lambda **kwargs: None)
    monkeypatch.setattr(main, "setup_logging", lambda *args, **kwargs: None)
    monkeypatch.setattr(main, "experiment_dir", None)
    monkeypatch.setattr(main, "experiment_logger", None)
    monkeypatch.setattr(main, "llm_client", None, raising=False)
    monkeypatch.setattr(main, "run_blocker_pipeline", lambda **kw: seen.append(kw["blocker_engine"]) or {"success": True})

    def session(**kwargs):
        seen.append(kwargs["blocker_engine"])
        raise RuntimeError("stop before the fuzzing loop")

    monkeypatch.setattr(main, "run_blocker_session", session)
    monkeypatch.setattr(main.oss_fuzz, "coverage", lambda *a, **k: None)
    monkeypatch.setattr(main.oss_fuzz, "run_all_fuzzers", lambda *a, **k: True)
    monkeypatch.setattr(main.oss_fuzz, "run_all_fuzzers_scheduled", lambda *a, **k: True)
    argv = [command, "demo", "--blocker-engine", "agentic"]
    if command == "run_all_fuzzer":
        argv += ["--use-blocker", "--blocker-before-fuzzing", "--run-fuzzers", "20", "--coverage-interval", "10"]
    monkeypatch.setattr(sys, "argv", ["main.py", *argv])
    main.main()
    assert seen and set(seen) == {"agentic"}


def test_legacy_does_not_import_the_new_engine():
    code = "import main, sys; sys.exit(any('blocker_process.agentic' in name for name in sys.modules))"
    assert subprocess.run([sys.executable, "-W", "ignore", "-c", code], cwd=REPO_ROOT).returncode == 0
