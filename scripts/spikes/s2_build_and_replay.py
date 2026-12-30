#!/usr/bin/env python3
"""S2: measure what the agentic engine will wait for, without any LLM.

For each project: how long one candidate build takes (with every harness of the
project, or only the few that matter), how long 64 inputs take to replay, how
often gdb can read the values of a branch, and whether those tell inputs apart.

Builds run in a scratch copy of the OSS-Fuzz tree. The corpus is only read and
the project's Docker image is put back afterwards.

    python scripts/spikes/s2_build_and_replay.py --project cjson \
        --corpus-root external/oss-fuzz/build/corpus --work-dir /tmp/s2 --output s2.json
"""

import argparse
import json
import os
import random
import re
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
OSS_FUZZ = REPO_ROOT / "external" / "oss-fuzz"
HARNESS_SUFFIXES = {".c", ".cc", ".cpp"}
BUILD_TIMEOUT = 3600
PARALLEL = 8
INPUTS_PER_BRANCH = 5
DEBUG_FLAGS = "\nexport CFLAGS=\"$CFLAGS -g -O0\"\nexport CXXFLAGS=\"$CXXFLAGS -g -O0\"\n"


# --- pure helpers ---------------------------------------------------------------


def condition_at(source: str, line: int) -> str:
    """The if/while statement that starts on this line, joined when it spans several."""
    text = " ".join(part.strip() for part in source.splitlines()[line - 1 : line + 9])
    start = re.search(r"\b(?:if|while)\s*\(", text)
    if not start:
        return text.split(";")[0]
    depth = 0
    for index in range(start.end() - 1, len(text)):
        depth += {"(": 1, ")": -1}.get(text[index], 0)
        if depth == 0:
            return text[start.start() : index + 1]
    return text


def operands_of(condition: str) -> list[str]:
    """Variables compared in a condition. Literals, macro constants and function calls are left out."""
    match = re.search(r"\b(?:if|while)\s*\((.*)\)", condition)
    if not match:
        return []
    found = []
    for part in re.split(r"&&|\|\||==|!=|<=|>=|(?<!-)>|<", match.group(1)):
        part = part.strip().lstrip("!( ").rstrip(") ")
        if re.fullmatch(r"[A-Za-z_]\w*(?:(?:->|\.)\w+|\[\w+\])*", part) and not part.isupper() and part not in found:
            found.append(part)
    return found


def line_count(lcov: str, source_file: str, line: int) -> int | None:
    inside = False
    for row in lcov.splitlines():
        if row.startswith("SF:"):
            inside = row[3:] == source_file
        elif inside and row.startswith(f"DA:{line},"):
            return int(row.split(",")[1])
    return None


def gdb_value(output: str) -> str | None:
    match = re.search(r"^\$\d+ = (.*)$", output, re.M)
    return match.group(1) if match and "<optimized out>" not in match.group(1) else None


def is_number(value: str | None) -> bool:
    return bool(re.match(r"(?:-?\d+(?!x)|true|false)\b", value or ""))


def blockers_by_target(experiments: list[Path], usable: set[str], max_targets: int) -> dict[str, list]:
    """Past blockers of the harnesses that still have a corpus, most blockers first."""
    found = defaultdict(set)
    for root in experiments:
        for path in root.glob("*/blocker_attempts.jsonl"):
            for line in path.read_text(encoding="utf-8").splitlines():
                row = json.loads(line)
                if row.get("target_name") in usable:
                    found[row["target_name"]].add((row["function_name"], int(row["branch_line_number"])))
    ranked = sorted(found, key=lambda target: (-len(found[target]), target))[:max_targets]
    return {target: sorted(found[target]) for target in ranked}


def sample_inputs(corpus: Path, destination: Path, count: int) -> list[str]:
    names = sorted(entry.name for entry in os.scandir(corpus) if entry.is_file())
    chosen = random.Random(0).sample(names, min(count, len(names)))
    destination.mkdir(parents=True, exist_ok=True)
    for name in chosen:
        shutil.copyfile(corpus / name, destination / name)
    return chosen


# --- measurements ---------------------------------------------------------------


def harnesses(project_dir: Path) -> list[Path]:
    return [path for path in project_dir.glob("llm_fuzzgen*") if path.suffix in HARNESS_SUFFIXES]


class Project:
    def __init__(self, name: str, work_dir: Path):
        self.name = name
        self.image = f"gcr.io/oss-fuzz/{name}"
        self.root = work_dir / "oss-fuzz"
        self.directory = self.root / "projects" / name
        self.out = self.root / "build" / "out" / name
        self.logs = work_dir / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        if not self.root.exists():
            shutil.copytree(OSS_FUZZ / "infra", self.root / "infra", symlinks=True)
        shutil.copytree(OSS_FUZZ / "projects" / name, self.directory, symlinks=True)

    def build(self, label: str, sanitizer: str, touch: Path | None = None) -> dict:
        if touch is not None:
            # What the engine does each round: one harness changed, the rest did not.
            with touch.open("a", encoding="utf-8") as stream:
                stream.write(f"\n// {label} {time.time_ns()}\n")
        command = [sys.executable, "infra/helper.py", "build_fuzzers", self.name, "--clean", f"--sanitizer={sanitizer}"]
        log = self.logs / f"{self.name}-{label}.log"
        started = time.perf_counter()
        with log.open("w") as stream:
            code = subprocess.run(
                command, cwd=self.root, stdout=stream, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                timeout=BUILD_TIMEOUT,
            ).returncode  # fmt: skip
        result = {"label": label, "harnesses": len(harnesses(self.directory)), "ok": code == 0}
        result["seconds"] = round(time.perf_counter() - started, 1)
        print(self.name, json.dumps(result), flush=True)
        return result

    def in_container(self, script: str, *volumes: tuple[Path, str]) -> subprocess.CompletedProcess:
        command = ["docker", "run", "--rm", "--network", "none", "-v", f"{self.out}:/out:ro"]
        for host, inside in volumes:
            command += ["-v", f"{host}:{inside}"]
        return subprocess.run(
            [*command, "--entrypoint", "bash", self.image, "-c", script],
            capture_output=True, text=True, errors="replace", timeout=900,
        )  # fmt: skip

    def keep_only(self, targets: set[str]) -> None:
        for path in harnesses(self.directory):
            if path.stem not in targets:
                path.unlink()


# Inputs run one by one: many harnesses write to a fixed path in /tmp, so parallel runs break
# each other. A harness that crashed can also hang in its own signal handler, hence KILL.
REPLAY = r"""
set -u
export BIN=/out/{target}
cd /tmp && mkdir -p profiles
one() {{
  LLVM_PROFILE_FILE="profiles/$(basename "$1").profraw" timeout -s KILL 20 "$BIN" -runs=1 "$1" >/dev/null 2>&1
  [ $? -eq 137 ] && echo KILLED
  true
}}
cover() {{
  n=$(basename "$1" .profraw)
  llvm-profdata merge -sparse "$1" -o "$n.profdata" 2>/dev/null &&
    llvm-cov export -format=lcov -instr-profile="$n.profdata" "$BIN" $FILES > "/results/$n.lcov" 2>/dev/null
}}
export -f one cover
now() {{ date +%s.%N; }}
a=$(now); find /inputs -type f -print0 | xargs -0 -I{{}} bash -c 'one {{}}'
b=$(now)
llvm-profdata merge -sparse profiles/*.profraw -o all.profdata
llvm-cov export -format=text -instr-profile=all.profdata "$BIN" > /results/all.json 2>/dev/null
export FILES="$(cat /results/files 2>/dev/null)"
d=$(now)
if [ -n "$FILES" ]; then find profiles -name '*.profraw' -print0 | xargs -0 -P{parallel} -I{{}} bash -c 'cover {{}}'; fi
e=$(now)
echo "TIMES $a $b $d $e $(ls profiles | wc -l)"
"""


def locate(export: Path, blockers: list[tuple[str, int]]) -> dict[tuple[str, int], str]:
    """The source file of each blocker, from the function list llvm-cov exports."""
    functions = json.loads(export.read_text(encoding="utf-8"))["data"][0]["functions"]
    names = [function["name"].rsplit(":", 1)[-1] for function in functions]
    demangled = subprocess.run(["c++filt"], input="\n".join(names), capture_output=True, text=True).stdout.splitlines()
    found = {}
    for function, name in zip(functions, demangled):
        lines = [line for region in function["regions"] for line in (region[0], region[2])]
        for blocker in blockers:
            if name == blocker[0] and min(lines) <= blocker[1] <= max(lines):
                found[blocker] = function["filenames"][0]
    return found


def replay(project: Project, target: str, blockers: list, inputs: Path, results: Path) -> dict:
    results.mkdir(parents=True)
    script = REPLAY.format(target=target, parallel=PARALLEL)
    volumes = ((inputs, "/inputs:ro"), (results, "/results"))
    project.in_container(script, *volumes)  # The first pass only finds out where the functions are.
    if not (results / "all.json").is_file():
        return {"target": target, "error": "no coverage exported"}
    files = locate(results / "all.json", blockers)
    (results / "files").write_text(" ".join(sorted(set(files.values()))), encoding="utf-8")
    output = project.in_container(script, *volumes).stdout
    times = re.search(r"TIMES (.*)", output)
    if not times:
        return {"target": target, "error": "replay failed"}
    a, b, d, e, profiles = (float(value) for value in times.group(1).split())
    lcov = {path.stem: path.read_text(encoding="utf-8") for path in results.glob("*.lcov")}
    reaching = {}
    for blocker, source_file in files.items():
        reaching[blocker] = [name for name, text in lcov.items() if line_count(text, source_file, blocker[1])]
    return {
        "target": target,
        "inputs": len(list(inputs.iterdir())),
        "profiles": int(profiles),
        "run_seconds_one_by_one": round(b - a, 2),
        "killed_after_20_seconds": output.count("KILLED"),
        f"coverage_seconds_parallel_{PARALLEL}": round(e - d, 2),
        "files": files,
        "reaching": reaching,
    }


def read_values(binary: Path, source_file: str, line: int, operands: list[str], seed: Path, scratch: Path) -> list:
    command = ["gdb", "-nx", "-batch", "-ex", "set pagination off", "-ex", f"break {Path(source_file).name}:{line}"]
    command += ["-ex", f"run -runs=1 {seed}"]
    for index, operand in enumerate(operands):
        command += ["-ex", f"echo \\nOPERAND{index}\\n", "-ex", f"print {operand}"]
    env = {**os.environ, "LLVM_PROFILE_FILE": str(scratch / "gdb.profraw"), "DEBUGINFOD_URLS": ""}
    try:
        done = subprocess.run(
            [*command, str(binary)], capture_output=True, text=True, errors="replace", timeout=60, cwd=scratch, env=env,
            stdin=subprocess.DEVNULL,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        return [None] * len(operands)
    parts = re.split(r"\nOPERAND\d+\n", done.stdout)[1:]
    return [gdb_value(part) for part in parts] + [None] * (len(operands) - len(parts))


def measure_gdb(project: Project, binaries: Path, measured: list[dict], inputs: Path, scratch: Path) -> list[dict]:
    rows = []
    sources = {}
    for result in measured:
        for (function, line), names in result.get("reaching", {}).items():
            source_file = result["files"][(function, line)]
            if source_file not in sources:
                sources[source_file] = project.in_container(f"cat '{source_file}'").stdout
            condition = condition_at(sources[source_file], line)
            operands = operands_of(condition)
            row = {"function": function[:80], "line": line, "condition": condition[:160], "operands": operands}
            row["inputs_reaching"] = len(names)
            if names and operands:
                started = time.perf_counter()
                values = [
                    read_values(binaries / result["target"], source_file, line, operands,
                                inputs / result["target"] / name, scratch)
                    for name in sorted(names)[:INPUTS_PER_BRANCH]
                ]  # fmt: skip
                row["seconds_per_input"] = round((time.perf_counter() - started) / len(values), 2)
                row["readable"] = [all(value[i] is not None for value in values) for i in range(len(operands))]
                numeric = [i for i in range(len(operands)) if all(is_number(value[i]) for value in values)]
                row["numeric"] = [operands[i] for i in numeric]
                row["distinct_numbers"] = len({tuple(value[i] for i in numeric) for value in values}) if numeric else 0
                row["inputs_read"] = len(values)
            rows.append(row)
    return rows


def measure(name: str, args: argparse.Namespace, work_dir: Path) -> dict:
    corpus = args.corpus_root / name
    usable = {path.stem for path in harnesses(OSS_FUZZ / "projects" / name) if (corpus / path.stem).is_dir()}
    chosen = blockers_by_target(args.experiments, usable, max_targets=3)
    if not chosen:
        raise SystemExit(f"No past blocker of {name} still has a harness and a corpus")
    project = Project(name, work_dir)
    inputs = work_dir / "inputs" / name
    for target in chosen:
        sample_inputs(corpus / target, inputs / target, args.inputs)
    touched = next(path for path in harnesses(project.directory) if path.stem == next(iter(chosen)))

    builds = []
    for sanitizer in ("address", "coverage"):
        builds.append(project.build(f"all-{sanitizer}-first", sanitizer))
        builds.append(project.build(f"all-{sanitizer}-one-changed", sanitizer, touched))
    project.keep_only(set(chosen))
    builds += [project.build(f"few-{kind}-one-changed", kind, touched) for kind in ("address", "coverage")]

    results = work_dir / "results" / name
    replays = [
        replay(project, target, blockers, inputs / target, results / target) for target, blockers in chosen.items()
    ]
    kept = work_dir / "standard" / name
    kept.mkdir(parents=True)
    for target in chosen:
        shutil.copy2(project.out / target, kept / target)
    scratch = work_dir / "scratch"
    scratch.mkdir(exist_ok=True)
    standard = measure_gdb(project, kept, replays, inputs, scratch)

    script = project.directory / "build.sh"
    first, rest = script.read_text(encoding="utf-8").split("\n", 1)
    script.write_text(first + DEBUG_FLAGS + rest, encoding="utf-8")
    builds.append(project.build("few-debug-coverage", "coverage", touched))
    debug = measure_gdb(project, project.out, replays, inputs, scratch) if builds[-1]["ok"] else []
    for item in replays:
        item["blockers_located"] = len(item.pop("files", {}))
        item["blockers_reached"] = sum(bool(names) for names in item.pop("reaching", {}).values())
        item["blockers"] = len(chosen[item["target"]])
    return {"project": name, "builds": builds, "replays": replays, "gdb_standard": standard, "gdb_debug": debug}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--project", action="append", required=True, help="Repeat for several.")
    parser.add_argument("--corpus-root", type=Path, required=True, help="Only read, never changed.")
    parser.add_argument("--experiments", type=Path, action="append", help="Where past blocker records are.")
    parser.add_argument("--work-dir", type=Path, required=True, help="An empty or new directory for the builds.")
    parser.add_argument("--inputs", type=int, default=64)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    args.experiments = args.experiments or [REPO_ROOT / "experiments"]
    work_dir = args.work_dir.resolve()
    if work_dir.exists() and any(work_dir.iterdir()):
        parser.error(f"{work_dir} is not empty")
    work_dir.mkdir(parents=True, exist_ok=True)

    report = []
    # One project after another: parallel builds would slow each other down and spoil the timings.
    for name in args.project:
        image, backup = f"gcr.io/oss-fuzz/{name}", f"gcr.io/oss-fuzz/{name}:before-s2"
        saved = subprocess.run(["docker", "tag", image, backup], capture_output=True).returncode == 0
        try:
            report.append(measure(name, args, work_dir))
        finally:
            if saved:
                subprocess.run(["docker", "tag", backup, image], check=True)
                subprocess.run(["docker", "rmi", backup], check=True, capture_output=True)
        if args.output:
            args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("Done. The work directory holds files owned by root; it can be removed when no longer needed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
