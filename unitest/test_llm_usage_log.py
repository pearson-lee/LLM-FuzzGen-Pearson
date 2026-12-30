import os
import threading
from pathlib import Path

import pytest
from langchain_core.messages import AIMessage

from blocker_process import blocker_classifier
from llm_interface import llm_client, usage_log

REPO_ROOT = Path(__file__).resolve().parents[1]


def message(tokens=(10, 2), text="ok"):
    usage = None
    if tokens:
        usage = {"input_tokens": tokens[0], "output_tokens": tokens[1], "total_tokens": sum(tokens)}
    return AIMessage(content=text, usage_metadata=usage)


@pytest.fixture(autouse=True)
def no_inherited_log(monkeypatch):
    monkeypatch.delenv(usage_log.ENV_VAR, raising=False)


def test_nothing_is_written_without_a_destination(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    reply = message()
    assert llm_client.check_response(reply, "m") is reply
    assert list(tmp_path.iterdir()) == []


def test_reply_is_returned_unchanged_and_the_call_is_logged(tmp_path):
    path = tmp_path / "deep" / "usage.jsonl"
    reply = message()
    with usage_log.recording(path) as usage:
        assert llm_client.check_response(reply, "m") is reply
        llm_client.check_response(message((30, 5)), "m")
    assert usage.totals() == {
        "llm_calls": 2,
        "input_tokens": 40,
        "output_tokens": 7,
        "max_call_input_tokens": 30,
    }
    assert usage.models() == ["m"]


def test_an_empty_reply_still_counts_and_still_fails(tmp_path):
    with usage_log.recording(tmp_path / "usage.jsonl") as usage:
        with pytest.raises(ValueError):
            llm_client.check_response(message(text=""), "m")
    assert usage.totals()["llm_calls"] == 1


def test_missing_token_counts_make_the_total_unknown(tmp_path):
    with usage_log.recording(tmp_path / "usage.jsonl") as usage:
        assert usage.totals()["llm_calls"] is None
        llm_client.check_response(message(), "m")
        llm_client.check_response(message(tokens=None), "m")
    totals = usage.totals()
    assert totals["llm_calls"] == 2
    assert totals["input_tokens"] is None and totals["max_call_input_tokens"] is None


def test_a_second_attempt_does_not_count_the_first(tmp_path):
    path = tmp_path / "usage.jsonl"
    for _ in range(2):
        with usage_log.recording(path) as usage:
            llm_client.check_response(message(), "m")
        assert usage.totals()["llm_calls"] == 1
    assert len(path.read_text(encoding="utf-8").splitlines()) == 2


def test_projects_running_in_parallel_threads_stay_apart(tmp_path):
    barrier = threading.Barrier(2)
    totals = {}

    def project(name, tokens):
        with usage_log.recording(tmp_path / f"{name}.jsonl") as usage:
            barrier.wait()
            llm_client.check_response(message((tokens, 1)), "m")
            barrier.wait()
        totals[name] = usage.totals()["input_tokens"]

    threads = [threading.Thread(target=project, args=item) for item in (("a", 100), ("b", 7))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert totals == {"a": 100, "b": 7}


def test_solver_subprocess_writes_to_the_same_log(tmp_path):
    child = tmp_path / "child.py"
    child.write_text(
        f"import sys\nsys.path.insert(0, {str(REPO_ROOT)!r})\n"
        "from langchain_core.messages import AIMessage\n"
        "from llm_interface import usage_log\n"
        "usage_log.record(AIMessage(content='x', usage_metadata="
        "{'input_tokens': 5, 'output_tokens': 1, 'total_tokens': 6}), 'child-model')\n"
        "print('{}')\n",
        encoding="utf-8",
    )
    with usage_log.recording(tmp_path / "usage.jsonl") as usage:
        result = blocker_classifier.run_program(child)
    assert result["returncode"] == 0, result["stderr"]
    assert usage.totals()["input_tokens"] == 5
    assert usage.models() == ["child-model"]
    assert usage_log.ENV_VAR not in os.environ


def test_an_unwritable_log_never_breaks_the_reply(tmp_path):
    blocked = tmp_path / "file"
    blocked.write_text("", encoding="utf-8")
    reply = message()
    with usage_log.recording(blocked / "usage.jsonl") as usage:
        assert llm_client.check_response(reply, "m") is reply
    assert usage.totals()["llm_calls"] is None


def test_calls_made_inside_the_real_graph_are_logged(tmp_path, monkeypatch):
    """LangGraph may run its nodes in other threads; the destination has to follow."""
    from langchain_core.language_models.fake_chat_models import GenericFakeChatModel

    class FakeModel(GenericFakeChatModel):
        model: str = "fake-model"

        def bind_tools(self, tools, **kwargs):
            return self

    monkeypatch.setattr(llm_client.LLMClient, "_instances", {})
    replies = iter([message((11, 3), "first"), message((13, 4), "```\nseed\n```")])
    monkeypatch.setattr(llm_client, "ChatOllama", lambda **kwargs: FakeModel(messages=replies))
    client = llm_client.LLMClient(backend="ollama", model_name="fake-model", temperature=0)
    with usage_log.recording(tmp_path / "usage.jsonl") as usage:
        assert client.generate("hello", thread_id=1) == "first"
        assert client.generate_seeds("hello") == ["seed"]
    assert usage.totals() == {
        "llm_calls": 2,
        "input_tokens": 24,
        "output_tokens": 7,
        "max_call_input_tokens": 13,
    }
    assert usage.models() == ["fake-model"]
