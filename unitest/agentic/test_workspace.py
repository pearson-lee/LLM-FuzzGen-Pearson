import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from blocker_process.agentic.workspace import Workspace, WorkspaceBusy

REPO_ROOT = Path(__file__).resolve().parents[2]


def project_files(oss_fuzz):
    return sorted(path.name for path in (oss_fuzz.oss_fuzz_dir / "projects" / "demo").iterdir())


CLEAN = ["llm_fuzzgen_demo.c", "project.yaml"]


def test_candidate_is_registered_before_its_file_exists(oss_fuzz, tmp_path, monkeypatch):
    with Workspace("demo", tmp_path / "case", ".c") as workspace:
        seen = []
        original = Path.write_text

        def spy(self, *args, **kwargs):
            if self.parent.name == "demo":
                seen.append(json.loads(workspace.registry_path.read_text(encoding="utf-8")))
            return original(self, *args, **kwargs)

        monkeypatch.setattr(Path, "write_text", spy)
        name = workspace.new_target_name("C1")
        workspace.install(name, "int candidate;")
        assert seen == [[name]]
        assert name.startswith("llm_fuzzgen_agentic_")
        assert f"{name}.c" in project_files(oss_fuzz)


def test_nothing_is_left_after_the_case_ends(oss_fuzz, tmp_path):
    with Workspace("demo", tmp_path / "case", ".c") as workspace:
        name = workspace.new_target_name("C1")
        workspace.install(name, "int candidate;")
        built = oss_fuzz.build_out_dir / "demo" / name
        built.parent.mkdir(parents=True)
        built.write_text("binary", encoding="utf-8")
    assert project_files(oss_fuzz) == CLEAN
    assert not built.exists()
    assert not workspace.registry_path.exists()


def test_nothing_is_left_when_the_case_raises(oss_fuzz, tmp_path):
    with pytest.raises(KeyboardInterrupt):
        with Workspace("demo", tmp_path / "case", ".c") as workspace:
            workspace.install(workspace.new_target_name("C1"), "int candidate;")
            raise KeyboardInterrupt
    assert project_files(oss_fuzz) == CLEAN


def test_leftovers_of_a_killed_process_are_removed_on_the_next_start(oss_fuzz, tmp_path):
    script = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "from external.oss_fuzz import OSSFuzz\n"
        "from blocker_process.agentic import workspace as w\n"
        "w.OSSFuzz = lambda: OSSFuzz(Path(sys.argv[1]))\n"
        "ws = w.Workspace('demo', Path(sys.argv[2]), '.c').__enter__()\n"
        "ws.install(ws.new_target_name('C1'), 'int candidate;')\n"
        "print('ready', flush=True)\n"
        "time.sleep(60)\n"
    )
    process = subprocess.Popen(
        [sys.executable, "-W", "ignore", "-c", script, str(oss_fuzz.oss_fuzz_dir), str(tmp_path / "killed")],
        cwd=REPO_ROOT,
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stdout.readline().strip() == "ready"
        assert project_files(oss_fuzz) != CLEAN
        with pytest.raises(WorkspaceBusy):
            Workspace("demo", tmp_path / "second", ".c").__enter__()
        assert project_files(oss_fuzz) != CLEAN, "a running case must not lose its candidate"
    finally:
        process.send_signal(signal.SIGKILL)
        process.wait()
        process.stdout.close()

    # A different case directory: the next run is usually a new experiment.
    with Workspace("demo", tmp_path / "next", ".c"):
        assert project_files(oss_fuzz) == CLEAN


def test_unreadable_registry_still_gets_cleaned(oss_fuzz, tmp_path):
    workspace = Workspace("demo", tmp_path / "case", ".c")
    workspace.registry_path.parent.mkdir(parents=True)
    workspace.registry_path.write_text("{broken", encoding="utf-8")
    (oss_fuzz.oss_fuzz_dir / "projects" / "demo" / "llm_fuzzgen_agentic_dead_c1.c").write_text("x", encoding="utf-8")
    with workspace:
        assert project_files(oss_fuzz) == CLEAN


def test_registry_can_never_remove_someone_elses_harness(oss_fuzz, tmp_path):
    workspace = Workspace("demo", tmp_path / "case", ".c")
    workspace.registry_path.parent.mkdir(parents=True)
    workspace.registry_path.write_text(json.dumps(["llm_fuzzgen_demo"]), encoding="utf-8")
    with workspace:
        pass
    assert project_files(oss_fuzz) == CLEAN


@pytest.mark.parametrize("name", ["llm_fuzzgen_demo", "../evil", "llm_fuzzgen_agentic_/../../x", "build"])
def test_only_this_cases_names_can_be_installed(oss_fuzz, tmp_path, name):
    with Workspace("demo", tmp_path / "case", ".c") as workspace:
        with pytest.raises(PermissionError):
            workspace.install(name, "int candidate;")
    assert project_files(oss_fuzz) == CLEAN


@pytest.mark.parametrize("relative", ["../outside.c", "/etc/outside.c", "candidates/../../outside.c"])
def test_writing_outside_the_case_directory_is_refused(oss_fuzz, tmp_path, relative):
    with Workspace("demo", tmp_path / "case", ".c") as workspace:
        with pytest.raises(PermissionError):
            workspace.write_case_file(relative, "x")
        written = workspace.write_case_file("candidates/C1.c", "int ok;")
    assert written.read_text(encoding="utf-8") == "int ok;"


def test_a_symlink_does_not_lead_outside(oss_fuzz, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    with Workspace("demo", tmp_path / "case", ".c") as workspace:
        (tmp_path / "case" / "link").symlink_to(outside)
        with pytest.raises(PermissionError):
            workspace.write_case_file("link/x.c", "x")


def test_builds_do_not_overlap(oss_fuzz, tmp_path):
    running, overlaps = [], []

    def build(workspace):
        with workspace.build_lock:
            overlaps.append(len(running))
            running.append(1)
            time.sleep(0.02)
            running.pop()

    with Workspace("demo", tmp_path / "case", ".c") as workspace:
        threads = [threading.Thread(target=build, args=(workspace,)) for _ in range(5)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert overlaps == [0] * 5
