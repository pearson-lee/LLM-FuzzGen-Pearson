import json
from concurrent.futures import ThreadPoolExecutor

from blocker_process.agentic import records
from blocker_process.agentic.case import Outcome


def read_lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_evidence_ids_are_unique_even_when_tools_run_together(tmp_path):
    case_records = records.CaseRecords(tmp_path)

    def add(index):
        return case_records.add_evidence("read_source", {"line": index}, "source", None, f"text {index}")

    with ThreadPoolExecutor(8) as pool:
        added = list(pool.map(add, range(40)))
    assert sorted(int(item.evidence_id[1:]) for item in added) == list(range(1, 41))
    for index, item in enumerate(added):
        assert (tmp_path / item.content_path).read_text(encoding="utf-8") == f"text {index}"


def test_a_repeated_case_keeps_the_earlier_records(tmp_path):
    first = records.CaseRecords(tmp_path)
    first.add_evidence("read_source", {}, "source", None, "first")
    first.write_outcome(Outcome("interrupted", "KeyboardInterrupt"))
    second = records.CaseRecords(tmp_path)
    assert second.add_evidence("read_source", {}, "source", None, "second").evidence_id == "E1"
    kept = tmp_path / "previous" / "1"
    assert json.loads((kept / "outcome.json").read_text(encoding="utf-8"))["kind"] == "interrupted"
    assert not (tmp_path / "outcome.json").exists()


def test_unknown_tokens_are_null_not_zero(tmp_path):
    case_records = records.CaseRecords(tmp_path)
    case_records.trace("llm_call", seconds=1.5, input_tokens=None, output_tokens=None)
    (line,) = read_lines(tmp_path / "trace.jsonl")
    assert line["event"] == "llm_call"
    assert line["input_tokens"] is None


def write_attempts(run, *rows):
    run.mkdir(parents=True, exist_ok=True)
    lines = "".join(json.dumps(row) + "\n" for row in rows)
    (run / "blocker_attempts.jsonl").write_text(lines, encoding="utf-8")


OLD = {"function_name": "old_parse", "branch_line_number": 7, "attempt_result": "failed"}
NEW = {
    "function_name": "demo_parse",
    "branch_line_number": 19,
    "attempt_result": "success",
    "engine": "agentic",
    "llm_calls": 3,
    "input_tokens": 1200,
    "output_tokens": 80,
    "max_call_input_tokens": 700,
}


def test_old_records_count_as_legacy_without_usage(tmp_path):
    write_attempts(tmp_path, OLD, NEW)
    old, new = records.read_attempts(tmp_path)
    assert old["engine"] == "legacy"
    assert old["llm_calls"] is None
    assert new["engine"] == "agentic"


def test_usage_command_shows_both_engines_and_marks_missing_numbers(tmp_path, capsys):
    write_attempts(tmp_path, OLD, NEW)
    assert records.main(["usage", str(tmp_path)]) == 0
    old_line, new_line = [line for line in capsys.readouterr().out.splitlines() if "_parse" in line]
    assert "legacy" in old_line and "無紀錄" in old_line and " 0" not in old_line
    assert "agentic" in new_line and "1200" in new_line and "700" in new_line


def test_usage_command_lists_every_call_of_one_blocker(tmp_path, capsys):
    from blocker_process.blocker_artifacts import blocker_artifact_id

    blocker = blocker_artifact_id("demo_parse", 19)
    case_dir = tmp_path / "blockers" / blocker / "agentic"
    case_records = records.CaseRecords(case_dir)
    case_records.trace("llm_call", input_tokens=500, output_tokens=40, seconds=1)
    case_records.trace("tool", tool="read_source")
    case_records.trace("llm_call", input_tokens=None, output_tokens=None, seconds=1)
    write_attempts(tmp_path, NEW)
    assert records.main(["usage", str(tmp_path), "--blocker", blocker]) == 0
    output = capsys.readouterr().out
    assert "500" in output and "無紀錄" in output and "read_source" not in output


def test_usage_command_reports_a_missing_run(tmp_path, capsys):
    assert records.main(["usage", str(tmp_path / "none")]) == 1
    assert "blocker_attempts.jsonl" in capsys.readouterr().err
