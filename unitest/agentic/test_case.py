import pytest

from blocker_process.agentic.case import CHECK_ORDER, Candidate, Case, Evidence, Outcome


def make_case() -> Case:
    return Case(
        case_id="run/blocker_19",
        project="demo",
        function="demo_parse",
        source_file="/src/demo/demo.c",
        branch_line=19,
        blocked_side_line=20,
        original_harness="int original;",
    )


def make_candidate() -> Candidate:
    return Candidate(candidate_id="C1", code_path="candidates/C1.c", target_name="llm_fuzzgen_agentic_ab_c1")


def test_outcome_can_only_be_set_once():
    case = make_case()
    case.finish(Outcome("unsolved", "call_limit"))
    with pytest.raises(ValueError, match="already finished"):
        case.finish(Outcome("solved", "flipped", solved_by="main_agent"))
    assert case.outcome.kind == "unsolved"
    with pytest.raises(AttributeError):
        case.outcome = None


def test_original_harness_cannot_change():
    case = make_case()
    with pytest.raises(AttributeError):
        case.original_harness = "int changed;"
    assert case.original_harness == "int original;"


def test_checks_run_in_a_fixed_order_and_stop_at_the_first_failure():
    assert CHECK_ORDER == ("build", "semantic", "runtime", "coverage")
    candidate = make_candidate()
    with pytest.raises(ValueError, match="expected build"):
        candidate.record_check("coverage", True)
    candidate.record_check("build", True)
    candidate.record_check("semantic", False, "entry point missing")
    with pytest.raises(ValueError, match="semantic already failed"):
        candidate.record_check("runtime", True)
    assert candidate.furthest_check == "build"
    assert not candidate.passed


def test_candidate_passes_only_with_all_four_checks():
    candidate = make_candidate()
    for name in CHECK_ORDER:
        assert not candidate.passed
        candidate.record_check(name, True)
    assert candidate.passed
    with pytest.raises(ValueError, match="already complete"):
        candidate.record_check("coverage", True)


def test_a_failed_check_needs_a_reason():
    with pytest.raises(ValueError, match="reason"):
        make_candidate().record_check("build", False)


def test_candidate_name_must_be_one_the_build_and_cleanup_recognise():
    with pytest.raises(ValueError, match="llm_fuzzgen"):
        Candidate(candidate_id="C1", code_path="x.c", target_name="demo_fuzzer")


@pytest.mark.parametrize(
    "kind, solved_by, valid",
    [
        ("solved", "main_agent", True),
        ("solved", "seed_probe", True),
        ("solved", "legacy_solver", False),
        ("solved", None, False),
        ("handed_off", "legacy_solver", True),
        ("handed_off", None, True),
        ("handed_off", "main_agent", False),
        ("unsolved", None, True),
        ("unsolved", "main_agent", False),
        ("infeasible_claim", None, True),
        ("interrupted", None, True),
        ("won", None, False),
    ],
)
def test_who_solved_it_must_match_how_it_ended(kind, solved_by, valid):
    if not valid:
        with pytest.raises(ValueError):
            Outcome(kind, "why", solved_by=solved_by)
        return
    assert Outcome(kind, "why", solved_by=solved_by).success is (solved_by is not None)


def test_outcome_needs_a_reason():
    with pytest.raises(ValueError, match="reason"):
        Outcome("unsolved", " ")


def test_evidence_kind_is_source_or_execution():
    with pytest.raises(ValueError, match="kind"):
        Evidence("E1", "read_source", {}, kind="guess", harness=None, content_path="evidence/E1.txt")
