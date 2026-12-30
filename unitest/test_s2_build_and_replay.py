import json

import pytest

from scripts.spikes import s2_build_and_replay as s2


@pytest.mark.parametrize(
    "condition, operands",
    [
        ("if (magic == DEMO_MAGIC) {", ["magic"]),
        ("if ((p->size > 4) && !flag)", ["p->size", "flag"]),
        ("while (i < buffer[2] || i != 0x10)", ["i", "buffer[2]"]),
        ("if (read_u32(ctx) == 7)", []),
        ("} else if (a.b <= limit) {", ["a.b", "limit"]),
        ("return x;", []),
    ],
)
def test_operands_of_a_branch(condition, operands):
    assert s2.operands_of(condition) == operands


@pytest.mark.parametrize(
    "value, numeric",
    [("7", True), ("-3", True), ("65 'A'", True), ("true", True), ("0x55", False), ('0x55 "ab"', False), (None, False)],
)
def test_only_numbers_count_as_a_distance(value, numeric):
    """A pointer differs between inputs too, but its address says nothing about being closer."""
    assert s2.is_number(value) is numeric


def test_condition_can_span_lines():
    source = "int f() {\n  if (a &&\n      b == 3) {\n    g();\n"
    assert s2.condition_at(source, 2) == "if (a && b == 3)"


def test_line_counts_come_from_lcov():
    lcov = "SF:/src/a.c\nDA:19,4\nDA:20,0\nend_of_record\nSF:/src/b.c\nDA:19,9\nend_of_record\n"
    assert s2.line_count(lcov, "/src/a.c", 19) == 4
    assert s2.line_count(lcov, "/src/a.c", 20) == 0
    assert s2.line_count(lcov, "/src/a.c", 21) is None


@pytest.mark.parametrize(
    "output, value",
    [("$1 = 7", "7"), ('$2 = 0x55 "ab"', '0x55 "ab"'), ('No symbol "x" in current context.', None), ("$1 = <optimized out>", None)],
)
def test_gdb_value(output, value):
    assert s2.gdb_value(output) == value


def test_blockers_are_grouped_by_the_targets_that_have_most(tmp_path):
    rows = [("f", 1, "t1"), ("f", "1", "t1"), ("g", 2, "t1"), ("h", 3, "t2"), ("gone", 4, "t3")]
    run = tmp_path / "experiments" / "run"
    run.mkdir(parents=True)
    keys = ("function_name", "branch_line_number", "target_name")
    lines = [json.dumps(dict(zip(keys, row))) for row in rows]
    (run / "blocker_attempts.jsonl").write_text("\n".join(lines), encoding="utf-8")
    found = s2.blockers_by_target([tmp_path / "experiments"], {"t1", "t2"}, max_targets=1)
    assert found == {"t1": [("f", 1), ("g", 2)]}


def test_sampling_copies_and_leaves_the_corpus_alone(tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    for index in range(10):
        (corpus / f"seed{index}").write_bytes(bytes([index]))
    before = {path.name: path.read_bytes() for path in corpus.iterdir()}
    chosen = s2.sample_inputs(corpus, tmp_path / "work", 4)
    assert len(chosen) == len(list((tmp_path / "work").iterdir())) == 4
    assert {path.name: path.read_bytes() for path in corpus.iterdir()} == before


def test_work_directory_must_be_empty(tmp_path):
    (tmp_path / "something").write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit):
        s2.main(["--project", "demo", "--corpus-root", str(tmp_path), "--work-dir", str(tmp_path)])
