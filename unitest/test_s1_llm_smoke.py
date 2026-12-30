import json

import pytest
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage

from scripts.spikes import s1_llm_smoke as smoke


@pytest.fixture
def called(monkeypatch):
    names = []

    def fake(name, ok=True):
        def run(backend, model):
            names.append((name, model))
            if not ok:
                raise RuntimeError("404 model not found")
            return {"tools_called": 1}

        return run

    checks = [(name, planned, fake(name)) for name, planned, _ in smoke.CHECKS]
    monkeypatch.setattr(smoke, "CHECKS", checks)
    return names, checks, fake


def test_nothing_is_called_without_confirm(called, capsys):
    names, _, _ = called

    assert smoke.main(["--model", "model-a", "--model", "model-b"]) == 0

    assert names == []
    output = capsys.readouterr().out
    assert "model-a" in output and "model-b" in output
    assert "--confirm" in output


def test_confirm_runs_every_check_and_writes_the_report(called, tmp_path):
    names, checks, _ = called
    report_path = tmp_path / "s1.json"

    assert smoke.main(["--model", "model-a", "--confirm", "--output", str(report_path)]) == 0

    assert names == [(name, "model-a") for name, _, _ in checks]
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert [item["status"] for item in report["results"]] == ["ok"] * len(checks)
    # No provider answered, so usage must read as missing rather than as zero.
    assert report["results"][0]["input_tokens"] is None


def test_unreachable_model_skips_the_remaining_checks(called, monkeypatch, tmp_path):
    names, checks, fake = called
    first_name, planned, _ = checks[0]
    monkeypatch.setattr(smoke, "CHECKS", [(first_name, planned, fake(first_name, ok=False)), *checks[1:]])
    report_path = tmp_path / "s1.json"

    assert smoke.main(["--model", "model-a", "--confirm", "--output", str(report_path)]) == 1

    assert names == [(first_name, "model-a")]
    results = json.loads(report_path.read_text(encoding="utf-8"))["results"]
    assert results[0]["status"] == "failed"
    assert "404" in results[0]["error"]
    assert {item["status"] for item in results[1:]} == {"skipped"}


def test_agent_check_requires_a_tool_call(monkeypatch):
    class ScriptedModel(GenericFakeChatModel):
        def bind_tools(self, tools, **kwargs):
            return self

    def use(*messages):
        monkeypatch.setattr(smoke, "new_chat_model", lambda backend, model: ScriptedModel(messages=iter(messages)))

    call = {"name": "read_branch_count", "args": {"line": 19}, "id": "1", "type": "tool_call"}
    use(AIMessage("", tool_calls=[call]), AIMessage("128"))
    assert smoke.check_new_agent("vertexai", "model-a")["tools_called"] == 1

    use(AIMessage("128"))
    with pytest.raises(RuntimeError, match="did not call"):
        smoke.check_new_agent("vertexai", "model-a")
