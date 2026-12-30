"""The default model lives in config.yaml only, so replacing a retired model is one edit."""

import re
import subprocess
from pathlib import Path

import config.config as config

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_no_command_hard_codes_its_own_default_model():
    tracked = subprocess.run(
        ["git", "ls-files", "*.py"], cwd=REPO_ROOT, capture_output=True, text=True, check=True
    ).stdout.split()
    offenders = [
        path
        for path in tracked
        # TODO_MD holds the scripts of past experiments; they stay as they were run.
        if not path.startswith(("unitest/", "TODO_MD/"))
        and (REPO_ROOT / path).is_file()
        and re.search(r"""default\s*=\s*["']gemini-""", (REPO_ROOT / path).read_text(encoding="utf-8"))
    ]
    assert offenders == []


def test_default_model_is_not_a_retired_one():
    assert not config.MODEL_NAME.startswith("gemini-2.")
