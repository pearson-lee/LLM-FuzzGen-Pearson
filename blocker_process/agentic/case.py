"""The data of one blocker being solved. Field rules: specs/001-blocker-case-outcome/data-model.md."""

from __future__ import annotations

from dataclasses import dataclass, field

CHECK_ORDER = ("build", "semantic", "runtime", "coverage")
TARGET_PREFIX = "llm_fuzzgen"  # The existing build and cleanup only recognise this prefix.
EVIDENCE_KINDS = ("source", "execution")
SOLVERS_BY_OUTCOME = {
    "solved": ("main_agent", "seed_probe"),
    "handed_off": ("legacy_solver", None),
    "infeasible_claim": (None,),
    "unsolved": (None,),
    "interrupted": (None,),
}


@dataclass(frozen=True)
class CheckResult:
    name: str
    passed: bool
    reason: str = ""


@dataclass
class Candidate:
    candidate_id: str
    code_path: str
    target_name: str
    seeds: tuple[str, ...] = ()
    checks: list[CheckResult] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.target_name.startswith(TARGET_PREFIX):
            raise ValueError(f"Candidate name must start with {TARGET_PREFIX}: {self.target_name}")

    def record_check(self, name: str, passed: bool, reason: str = "") -> None:
        if self.checks and not self.checks[-1].passed:
            raise ValueError(f"{self.checks[-1].name} already failed, so {name} must not run")
        if self.passed:
            raise ValueError("The checks are already complete")
        expected = CHECK_ORDER[len(self.checks)]
        if name != expected:
            raise ValueError(f"Got check {name}, expected {expected}")
        if not passed and not reason.strip():
            raise ValueError(f"A failed {name} check needs a reason")
        self.checks.append(CheckResult(name, passed, reason))

    @property
    def passed(self) -> bool:
        return len(self.checks) == len(CHECK_ORDER) and self.checks[-1].passed

    @property
    def furthest_check(self) -> str | None:
        """The last check that passed."""
        passed = [check.name for check in self.checks if check.passed]
        return passed[-1] if passed else None


@dataclass(frozen=True)
class Evidence:
    evidence_id: str
    tool: str
    args: dict
    kind: str
    harness: str | None  # "original", a candidate_id, or None when no harness was involved.
    content_path: str

    def __post_init__(self) -> None:
        if self.kind not in EVIDENCE_KINDS:
            raise ValueError(f"Evidence kind must be one of {EVIDENCE_KINDS}: {self.kind}")


@dataclass(frozen=True)
class Verdict:
    dependency: str
    value_source: str
    reason: str
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True)
class Outcome:
    kind: str
    reason: str
    solved_by: str | None = None

    def __post_init__(self) -> None:
        if self.kind not in SOLVERS_BY_OUTCOME:
            raise ValueError(f"Unknown outcome kind: {self.kind}")
        if self.solved_by not in SOLVERS_BY_OUTCOME[self.kind]:
            raise ValueError(f"Outcome {self.kind} cannot have solved_by={self.solved_by}")
        if not self.reason.strip():
            raise ValueError("An outcome needs a reason")

    @property
    def success(self) -> bool:
        return self.solved_by is not None


@dataclass(frozen=True)
class Case:
    """Only `candidates` grows and only `finish` sets the outcome; everything else is fixed."""

    case_id: str
    project: str
    function: str
    source_file: str | None
    branch_line: int
    blocked_side_line: int
    original_harness: str
    candidates: list[Candidate] = field(default_factory=list)
    _outcomes: list[Outcome] = field(default_factory=list, repr=False)

    @property
    def outcome(self) -> Outcome | None:
        return self._outcomes[0] if self._outcomes else None

    def finish(self, outcome: Outcome) -> None:
        if self._outcomes:
            raise ValueError(f"Case {self.case_id} already finished as {self._outcomes[0].kind}")
        self._outcomes.append(outcome)
