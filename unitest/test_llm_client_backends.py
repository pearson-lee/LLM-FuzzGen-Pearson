"""Pin how the legacy LLM client builds its models and runs its tool loop.

Nothing here contacts a provider: models are constructed but never invoked, and
the tool loop runs against a scripted model.
"""

import pytest
from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.runnables import RunnableLambda

import config.config as config
from llm_interface import llm_client


@pytest.fixture
def make_client(monkeypatch):
    monkeypatch.setenv("GOOGLE_API_KEY", "not-a-real-key")
    monkeypatch.setenv("VERTEXAI_PROJECT_ID", "test-project")
    monkeypatch.setenv("VERTEXAI_LOCATION", "us-central1")
    monkeypatch.setattr(llm_client.LLMClient, "_instances", {})
    return lambda backend, **kwargs: llm_client.LLMClient(backend=backend, model_name="gemini-2.5-flash", **kwargs)


def _chat_model(client):
    """Unwrap retry -> sequence -> binding down to the provider's chat model."""
    model = client._llm_without_tools.bound.first
    while hasattr(model, "bound"):
        model = model.bound
    return model


def _safety(model) -> dict[str, str]:
    return {category.name: threshold.name for category, threshold in model.safety_settings.items()}


def test_gemini_backend_keeps_its_settings(make_client):
    model = _chat_model(make_client("gemini", temperature=0.1))

    assert model.model.removeprefix("models/") == "gemini-2.5-flash"
    assert model.temperature == 0.1
    assert model.max_output_tokens == config.MAX_TOKENS
    assert model.thinking_budget == config.THINK_BUDGET_TOKEN
    safety = _safety(model)
    assert set(safety.values()) == {"OFF"}
    assert {
        "HARM_CATEGORY_DANGEROUS_CONTENT",
        "HARM_CATEGORY_HATE_SPEECH",
        "HARM_CATEGORY_HARASSMENT",
        "HARM_CATEGORY_SEXUALLY_EXPLICIT",
        "HARM_CATEGORY_CIVIC_INTEGRITY",
    } <= set(safety)


def test_vertexai_backend_keeps_its_settings(make_client):
    client = make_client("vertexai", temperature=0.1)
    model = _chat_model(client)

    assert model.model_name.rsplit("/", 1)[-1] == "gemini-2.5-flash"
    assert model.temperature == 0.1
    assert model.max_output_tokens == config.MAX_TOKENS
    assert model.thinking_budget == config.THINK_BUDGET_TOKEN
    assert _safety(model) == {
        "HARM_CATEGORY_DANGEROUS_CONTENT": "BLOCK_NONE",
        "HARM_CATEGORY_HATE_SPEECH": "BLOCK_NONE",
        "HARM_CATEGORY_HARASSMENT": "BLOCK_NONE",
        "HARM_CATEGORY_SEXUALLY_EXPLICIT": "BLOCK_NONE",
    }
    assert client._llm_without_tools.bound.first.kwargs == {"timeout": 90.0}


def test_default_temperature_comes_from_config(make_client):
    assert make_client("gemini").temperature == config.FUZZ_TARGET_TEMPERATURE


def _script(client, responses):
    seen = []

    def reply(messages):
        seen.append(list(messages))
        return responses[len(seen) - 1]

    client._llm = RunnableLambda(reply)
    return seen


def _tool_call(name, args):
    return AIMessage("", tool_calls=[{"name": name, "args": args, "id": "call-1", "type": "tool_call"}])


SEARCH_ARGS = {"project_name": "demo", "function_name_pattern": "demo_parse"}


def test_tool_result_goes_back_to_the_model(make_client, monkeypatch):
    monkeypatch.setattr("llm_interface.tools.introspector.get_all_functions", lambda **kwargs: [])
    client = make_client("gemini")
    seen = _script(
        client,
        [_tool_call("search_function", SEARCH_ARGS), AIMessage("x <fuzz_target>int a;</fuzz_target> y")],
    )

    assert client.generate("prompt", thread_id=1) == "int a;"
    assert isinstance(seen[1][-1], ToolMessage)
    assert seen[1][-1].content == "No functions found for demo"


def test_failing_tool_is_reported_to_the_model_instead_of_ending_the_call(make_client, monkeypatch):
    def fail(**kwargs):
        raise KeyError("function_name")

    monkeypatch.setattr("llm_interface.tools.introspector.get_all_functions", fail)
    client = make_client("gemini")
    seen = _script(client, [_tool_call("search_function", SEARCH_ARGS), AIMessage("recovered")])

    assert client.generate("prompt", thread_id=1) == "recovered"
    assert seen[1][-1].content == "Error: KeyError('function_name')\n Please fix your mistakes."


def test_wrong_tool_arguments_are_reported_to_the_model(make_client):
    client = make_client("gemini")
    seen = _script(client, [_tool_call("search_function", {"project_name": "demo"}), AIMessage("recovered")])

    assert client.generate("prompt", thread_id=1) == "recovered"
    assert "function_name_pattern" in seen[1][-1].content


def test_same_thread_keeps_the_conversation(make_client):
    client = make_client("gemini")
    seen = _script(client, [AIMessage("first"), AIMessage("second")])

    client.generate("one", thread_id=7)
    client.generate("two", thread_id=7)

    assert [message.content for message in seen[1]] == ["one", "first", "two"]


SIGNED_TEXT = "<fuzz_target>int a;</fuzz_target>"


# LangChain 1.x wraps signed or Gemini 3 text in blocks; 0.3 returned a plain string.
@pytest.mark.parametrize(
    "content",
    [
        SIGNED_TEXT,
        [SIGNED_TEXT],
        [{"type": "text", "text": SIGNED_TEXT, "thought_signature": "c2ln"}],
        [{"type": "thinking", "thinking": "private notes"}, {"type": "text", "text": SIGNED_TEXT}],
        [{"type": "thinking", "thinking": "private notes"}, SIGNED_TEXT],
    ],
)
def test_generate_reads_text_from_every_content_shape(make_client, content):
    client = make_client("gemini")
    _script(client, [AIMessage(content)])

    assert client.generate("prompt", thread_id=1) == "int a;"


def test_unmarked_text_block_is_returned_without_its_wrapper(make_client):
    client = make_client("gemini")
    _script(client, [AIMessage([{"type": "text", "text": '{"reason": "x"}', "thought_signature": "c2ln"}])])

    assert client.generate("prompt", thread_id=1) == '{"reason": "x"}'


def test_seed_and_dictionary_generation_read_text_blocks(make_client):
    client = make_client("gemini")

    def reply(text):
        return RunnableLambda(lambda messages: AIMessage([{"type": "text", "text": text}]))

    client._llm_without_tools = reply("<seeds>```one```\n```two```</seeds>")
    assert client.generate_seeds("prompt") == ["one", "two"]
    client._llm_without_tools = reply('```text\nkw="MEMO"\n```')
    assert client.generate_dict("prompt") == 'kw="MEMO"'


def test_response_without_text_or_tool_calls_is_rejected():
    for content in ("", [], [{"type": "thinking", "thinking": "private notes"}]):
        with pytest.raises(ValueError, match="empty response"):
            llm_client.ensure_response_not_empty(AIMessage(content))
    with_tool = _tool_call("search_function", SEARCH_ARGS)
    assert llm_client.ensure_response_not_empty(with_tool) is with_tool
