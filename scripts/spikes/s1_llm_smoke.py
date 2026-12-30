#!/usr/bin/env python3
"""S1: check that the upgraded packages can really talk to the chosen model.

Calls a paid model, so it only prints its plan unless --confirm is given.

    python scripts/spikes/s1_llm_smoke.py --model gemini-2.5-flash
    python scripts/spikes/s1_llm_smoke.py --model gemini-2.5-flash --confirm --output s1.json
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from langchain_core.callbacks import get_usage_metadata_callback

import config.config as config

MAX_AGENT_CALLS = 4


def new_chat_model(backend: str, model: str):
    """Build the model class planned for the new engine (D3)."""
    from langchain_google_genai import ChatGoogleGenerativeAI

    kwargs = dict(model=model, temperature=0, max_output_tokens=1024, max_retries=1, timeout=90)
    if backend == "vertexai":
        kwargs.update(
            vertexai=True,
            project=os.getenv("VERTEXAI_PROJECT_ID") or os.getenv("GOOGLE_CLOUD_PROJECT") or config.VERTEXAI_PROJECT_ID,
            location=os.getenv("VERTEXAI_LOCATION") or config.VERTEXAI_LOCATION,
        )
    return ChatGoogleGenerativeAI(**kwargs)


def check_reachable(backend: str, model: str) -> dict:
    response = new_chat_model(backend, model).invoke("Reply with the single word OK.")
    return {"content_type": type(response.content).__name__, "reply": str(response.text)[:80]}


def check_legacy_text(backend: str, model: str) -> dict:
    from llm_interface.llm_client import LLMClient, new_thread_id

    reply = LLMClient(backend=backend, model_name=model, temperature=0).generate(
        "Reply with exactly this and call no tool: <fuzz_target>int a;</fuzz_target>",
        thread_id=new_thread_id("s1", "text"),
    )
    if reply != "int a;":
        raise RuntimeError(f"legacy client returned {reply!r} instead of 'int a;'")
    return {"reply": reply}


def check_legacy_tool(backend: str, model: str) -> dict:
    from llm_interface import tools
    from llm_interface.llm_client import LLMClient, new_thread_id

    calls = []
    original = tools.introspector.get_all_functions
    # A local stand-in keeps the check independent of the Fuzz Introspector server.
    tools.introspector.get_all_functions = lambda **kwargs: calls.append(kwargs) or []
    try:
        reply = LLMClient(backend=backend, model_name=model, temperature=0).generate(
            "Call search_function with project_name 'demo' and function_name_pattern 'demo_parse', "
            "then reply with the text it returned.",
            thread_id=new_thread_id("s1", "tool"),
        )
    finally:
        tools.introspector.get_all_functions = original
    if not calls:
        raise RuntimeError("legacy client did not call the tool")
    if not reply:
        raise RuntimeError("legacy client returned nothing after the tool call")
    return {"tools_called": len(calls), "reply": reply[:80]}


def check_new_agent(backend: str, model: str) -> dict:
    from langchain.agents import create_agent
    from langchain.agents.middleware import ModelCallLimitMiddleware
    from langchain_core.tools import tool

    calls = []

    @tool
    def read_branch_count(line: int) -> str:
        """Return how many times a source line was executed."""
        calls.append(line)
        return "128"

    agent = create_agent(
        new_chat_model(backend, model),
        tools=[read_branch_count],
        middleware=[ModelCallLimitMiddleware(run_limit=MAX_AGENT_CALLS, exit_behavior="end")],
    )
    result = agent.invoke(
        {"messages": [("user", "Use the tool to read the count of line 19, then reply with the number only.")]}
    )
    if not calls:
        raise RuntimeError("the new agent did not call its tool")
    return {"tools_called": len(calls), "reply": str(result["messages"][-1].text)[:80]}


# (name, expected model calls, check)
CHECKS = [
    ("reachable", 1, check_reachable),
    ("legacy_text", 1, check_legacy_text),
    ("legacy_tool", 2, check_legacy_tool),
    ("new_agent", 2, check_new_agent),
]


def run_check(check, backend: str, model: str) -> dict:
    started_at = time.perf_counter()
    with get_usage_metadata_callback() as usage:
        try:
            result = {"status": "ok", **check(backend, model)}
        except Exception as exc:
            result = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"[:500]}
    totals = list(usage.usage_metadata.values())
    for key in ("input_tokens", "output_tokens"):
        result[key] = sum(item[key] for item in totals) if totals else None
    result["seconds"] = round(time.perf_counter() - started_at, 2)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--backend", default="vertexai", choices=["vertexai", "gemini"])
    parser.add_argument("--model", action="append", help="Model to check; repeat for several.")
    parser.add_argument("--confirm", action="store_true", help="Really call the model. This costs money.")
    parser.add_argument("--output", type=Path, help="Write the report to this JSON file.")
    args = parser.parse_args(argv)
    models = args.model or [config.MODEL_NAME]

    print(f"Backend: {args.backend}")
    for model in models:
        print(f"Model {model}: about {sum(planned for _, planned, _ in CHECKS)} calls")
        for name, planned, _ in CHECKS:
            print(f"  - {name}: {planned}")
    print("The legacy client retries a failing call up to 10 times, so errors can add calls.")
    if not args.confirm:
        print("Nothing was called. Add --confirm to run these paid calls.")
        return 0

    results = []
    for model in models:
        reachable = True
        for name, _, check in CHECKS:
            result = run_check(check, args.backend, model) if reachable else {"status": "skipped"}
            if name == CHECKS[0][0] and result["status"] == "failed":
                reachable = False
            results.append({"model": model, "check": name, **result})
            print(json.dumps(results[-1], ensure_ascii=False))
    if args.output:
        report = {"backend": args.backend, "results": results}
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if all(item["status"] == "ok" for item in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
