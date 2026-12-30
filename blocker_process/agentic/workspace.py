"""Temporary harnesses in the OSS-Fuzz project: register, install, clean up.

OSS-Fuzz only builds what is inside the project directory, so a candidate has
to be placed there for a while. Every name is registered before its file is
created, and the registry sits next to the build tree rather than in the
experiment, so the next run can clean up after a killed one.
"""

from __future__ import annotations

import fcntl
import json
import logging
import os
import re
import secrets
import threading
from pathlib import Path

from external.oss_fuzz import OSSFuzz

logger = logging.getLogger(__name__)

NAME_PREFIX = "llm_fuzzgen_agentic_"
_NAME_RE = re.compile(re.escape(NAME_PREFIX) + r"[a-z0-9_]+")


class WorkspaceBusy(RuntimeError):
    """Another process is solving a blocker of the same project."""


class Workspace:
    """Owns one project for the length of one case. Use it as a context manager."""

    def __init__(self, project: str, case_dir: Path, suffix: str):
        self.project = project
        self.case_dir = Path(case_dir)
        self.suffix = suffix
        # Tools of one model turn run in parallel, but they share build/out.
        self.build_lock = threading.RLock()
        self._oss_fuzz = OSSFuzz()
        self._project_dir = self._oss_fuzz.oss_fuzz_dir / "projects" / project
        state_dir = self._oss_fuzz.oss_fuzz_dir / "build" / "agentic_workspace"
        self.registry_path = state_dir / f"{project}.json"
        self._lock_path = state_dir / f"{project}.lock"
        self._lock_file = None
        self._token = secrets.token_hex(4)
        self._names: list[str] = []

    def __enter__(self) -> Workspace:
        self._lock_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock_file = self._lock_path.open("w")
        try:
            fcntl.flock(self._lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self._lock_file.close()
            raise WorkspaceBusy(f"Another case is already running on project {self.project}") from exc
        try:
            self._names = self._leftovers()
            self.clean()
            self.case_dir.mkdir(parents=True, exist_ok=True)
        except BaseException:
            self._lock_file.close()
            raise
        return self

    def __exit__(self, *exc_info) -> None:
        try:
            self.clean()
        finally:
            self._lock_file.close()  # Also releases the lock.

    def new_target_name(self, candidate_id: str) -> str:
        return f"{NAME_PREFIX}{self._token}_{candidate_id.lower()}"

    def install(self, target_name: str, code: str) -> Path:
        """Put a candidate into the project so that OSS-Fuzz builds it."""
        if not _NAME_RE.fullmatch(target_name):
            raise PermissionError(f"Not a temporary harness name: {target_name}")
        with self.build_lock:
            if target_name not in self._names:
                self._names.append(target_name)
                self._save()
            path = self._project_dir / f"{target_name}{self.suffix}"
            path.write_text(code, encoding="utf-8")
            return path

    def clean(self) -> None:
        """Remove every registered candidate with its build output and corpus."""
        with self.build_lock:
            for name in list(self._names):
                self._oss_fuzz.remove_target(self.project, name)
                self._names.remove(name)
                self._save()
            self.registry_path.unlink(missing_ok=True)

    def write_case_file(self, relative: str, content: str) -> Path:
        """Write inside the case directory; anything that leads outside is refused."""
        root = self.case_dir.resolve()
        path = (root / relative).resolve()
        if not path.is_relative_to(root) or path == root:
            raise PermissionError(f"Writing outside the case directory is not allowed: {relative}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def _leftovers(self) -> list[str]:
        if not self.registry_path.exists():
            return []
        try:
            names = json.loads(self.registry_path.read_text(encoding="utf-8"))
        except ValueError:
            logger.warning("Unreadable workspace registry %s; looking for leftovers by name.", self.registry_path)
            names = sorted({path.stem for path in self._project_dir.glob(f"{NAME_PREFIX}*")})
        # A damaged registry must never lead to deleting a real harness.
        return [name for name in names if isinstance(name, str) and _NAME_RE.fullmatch(name)]

    def _save(self) -> None:
        temporary = self.registry_path.with_suffix(".tmp")
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(self._names, stream)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(self.registry_path)
