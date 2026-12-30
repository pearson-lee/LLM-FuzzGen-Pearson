"""Pin the exact prompts the legacy blocker solvers send to the model.

The legacy engine is the control group, so its prompts must not drift while the
new engine is built. After an intended legacy change, refresh the files with:

    UPDATE_LEGACY_SNAPSHOTS=1 python -m pytest unitest/test_legacy_prompt_snapshot.py
"""

import argparse
import os
from pathlib import Path

import pytest

from blocker_process import blocker_classifier
from blocker_process.dependent import input_dependent_harness_generator as harness_generator
from blocker_process.dependent import input_dependent_seed_generator as seed_generator
from blocker_process.independent import input_independent_solver as independent_solver
from external.oss_fuzz import OSSFuzz
from prompts import prompt_generator

REPO_ROOT = Path(__file__).resolve().parent.parent
SNAPSHOT_DIR = Path(__file__).resolve().parent / "legacy_snapshots"
FIXTURE_DIR = SNAPSHOT_DIR / "fixture"


def _args(**overrides) -> argparse.Namespace:
    values = dict(
        project_name="demo",
        language="c",
        function_name="demo_parse",
        branch_line_number="19",
        blocked_side_line_number="20",
        blocker_line_code="if (magic == DEMO_MAGIC) {",
        blocked_side_line_code="ctx->mode = DEMO_MODE_EXTENDED;",
        branch_hit_count="128",
        source_file=str(FIXTURE_DIR / "demo.c"),
        source_api_file="/src/demo/demo.c",
        header_file=str(FIXTURE_DIR / "demo.h"),
        fuzz_file=str(FIXTURE_DIR / "llm_fuzzgen_demo.c"),
        triggering_input="inline-seed",
        runtime_blocker_segment_file=None,
        runtime_blocker_segment="LLVMFuzzerTestOneInput -> demo_parse",
        runtime_blocker_segment_source_codes_file=None,
        runtime_blocker_segment_source_codes="int demo_parse(...) { /* runtime */ }",
        cfg_call_chain_file=None,
        cfg_call_chain="LLVMFuzzerTestOneInput\n  demo_parse",
        cfg_source_codes_file=None,
        cfg_source_codes="int demo_parse(...) { /* cfg */ }",
        blocker_call_sites_file=None,
        blocker_call_sites="llm_fuzzgen_demo.c:8 demo_parse(&ctx, data, size)",
        mode="symcc",
    )
    values.update(overrides)
    return argparse.Namespace(**values)


def _classifier() -> str:
    return blocker_classifier.format_prompt(
        blocker_classifier.load_text(blocker_classifier.TEMPLATE_PATH), _args()
    )


def _independent_context() -> dict:
    context = independent_solver.collect_prompt_context(_args(), OSSFuzz())
    context.pop("_symbol_evidence_data")
    return context


def _independent_reference_guided() -> str:
    return prompt_generator.blocker_reference_guided_prompt(**_independent_context())


def _independent_dedicated() -> str:
    return prompt_generator.blocker_dedicated_generation_prompt(
        **_independent_context(), ref_handoff_summary="Reference-guided stage failed."
    )


def _independent_second_iteration() -> str:
    return independent_solver.build_iteration_prompt(
        "BASE PROMPT",
        iteration_index=2,
        max_iterations=3,
        previous_evaluation={
            "branch_line_reached": True,
            "branch_hit_count_raw": "128",
            "runtime_diagnosis": "predicate_state_failure",
            "strategy_contract": "trigger_api: demo_parse",
            "compile_api_diagnostics": [{"symbol": "demo_open", "kind": "symbol_not_found"}],
        },
        previous_code="int previous(void);",
    )


def _independent_compile_fix() -> str:
    return prompt_generator.blocker_compile_fix_prompt(
        project_name="demo",
        language="c",
        compile_error="error: unknown type name 'demo_ctx'",
        previous_code="int previous(void);",
        iteration_feedback="Iteration 1 failed to compile.",
        strategy_contract="trigger_api: demo_parse",
        preserve_seed_compatibility=True,
    )


def _dependent_seed_second_iteration() -> str:
    return seed_generator.build_iteration_prompt(
        "BASE PROMPT",
        iteration_index=2,
        max_iterations=3,
        previous_generator_code="print('previous')",
        previous_rationale="Try the magic value.",
        previous_analysis_summary=["The branch was reached."],
        evaluation_summary="branch=128 blocked=0",
        generated_seed_preview="seed_01.bin",
        family_summary_text="magic: branch=128",
    )


def _dependent_seed_fix() -> str:
    return seed_generator.build_generator_fix_prompt(
        base_prompt="BASE PROMPT",
        validation_kind="syntax_error",
        validation_output="SyntaxError: invalid syntax",
        previous_generator_code="print('previous'",
        previous_rationale="Try the magic value.",
        fix_attempt_index=1,
        max_fix_attempts=2,
    )


def _dependent_harness_repair() -> str:
    return harness_generator.build_harness_repair_prompt(
        "BASE PROMPT",
        "native_build_error",
        "error: unknown type name 'demo_ctx'",
        "int previous(void);",
        language="c",
    )


def _harness_mode(mode: str):
    return lambda: harness_generator.build_prompt(_args(mode=mode))


PROMPTS = {
    "classifier": _classifier,
    "independent_reference_guided": _independent_reference_guided,
    "independent_dedicated": _independent_dedicated,
    "independent_iteration_2": _independent_second_iteration,
    "independent_compile_fix": _independent_compile_fix,
    "dependent_seed_fresh": lambda: seed_generator.build_prompt(_args(), "fresh"),
    "dependent_seed_mutation": lambda: seed_generator.build_prompt(_args(), "mutation"),
    "dependent_seed_iteration_2": _dependent_seed_second_iteration,
    "dependent_seed_fix": _dependent_seed_fix,
    "dependent_harness_repair": _dependent_harness_repair,
    **{
        f"dependent_harness_{mode}": _harness_mode(mode)
        for mode in sorted(harness_generator.TEMPLATE_BY_MODE)
    },
}


@pytest.mark.parametrize("name", sorted(PROMPTS))
def test_legacy_prompt_is_unchanged(name: str) -> None:
    actual = PROMPTS[name]().replace(str(REPO_ROOT), "<REPO>")
    snapshot = SNAPSHOT_DIR / f"{name}.txt"
    if os.getenv("UPDATE_LEGACY_SNAPSHOTS") == "1":
        snapshot.write_text(actual, encoding="utf-8", newline="")
    # newline="" keeps carriage returns visible to the comparison.
    with snapshot.open(encoding="utf-8", newline="") as handle:
        assert actual == handle.read()


def test_first_iteration_uses_the_base_prompt_as_is() -> None:
    assert independent_solver.build_iteration_prompt("BASE PROMPT", 1, 3) == "BASE PROMPT"
    assert seed_generator.build_iteration_prompt("BASE PROMPT", 1, 3) == "BASE PROMPT"
