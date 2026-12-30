import argparse

import pytest

from blocker_process.agentic import workspace as workspace_module
from external.oss_fuzz import OSSFuzz

HARNESS = "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n"


@pytest.fixture
def oss_fuzz(tmp_path, monkeypatch):
    """A throwaway OSS-Fuzz tree with one project and its original harness."""
    root = tmp_path / "oss-fuzz"
    project = root / "projects" / "demo"
    project.mkdir(parents=True)
    (project / "project.yaml").write_text("language: c\n", encoding="utf-8")
    (project / "llm_fuzzgen_demo.c").write_text(HARNESS, encoding="utf-8")
    fake = OSSFuzz(root)
    # The real one starts a container to fix file ownership.
    monkeypatch.setattr(fake, "_normalize_artifact_permissions", lambda *args: None)
    monkeypatch.setattr(workspace_module, "OSSFuzz", lambda: fake)
    return fake


@pytest.fixture
def blocker_args(oss_fuzz, tmp_path):
    return argparse.Namespace(
        backend="vertexai",
        model="model-under-test",
        project_name="demo",
        function_name="demo_parse",
        branch_line_number="19",
        blocked_side_line_number="20",
        source_file=None,
        source_api_file="/src/demo/demo.c",
        fuzz_file=str(oss_fuzz.oss_fuzz_dir / "projects" / "demo" / "llm_fuzzgen_demo.c"),
        target_name="llm_fuzzgen_demo",
        output_root=str(tmp_path / "blocker"),
        log_dir=None,
    )
