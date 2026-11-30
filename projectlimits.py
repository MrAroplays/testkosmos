"""
Per-project resource limits and disk quota.

Phase 2 applied one global ceiling to every project. This module makes the
limits per project, persists them, and reports what is actually enforced
versus what the platform cannot enforce.

What is real, and where:

  * CPU and memory on Linux/macOS: rlimits set by runtime_launcher.py before
    exec (RLIMIT_AS / RLIMIT_DATA / RLIMIT_CPU / RLIMIT_NPROC). Kernel
    enforced, no cooperation from the project needed.
  * CPU and memory on Windows: a Job Object (JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_ACTIVE_PROCESS). Also
    kernel enforced.
  * CPU share (relative weight) is NOT applied outside Docker. rlimits cap
    total CPU time, not a percentage. Saying otherwise would be a lie, so the
    status reports it as unsupported.
  * Disk quota: enforced by us, at the boundaries we control (upload, zip
    extraction, file writes, template apply, git clone). It is a quota, not a
    filesystem quota: a project that writes from its own code can exceed it
    until the next check. Reported as such.

Limits live in one JSON file per project under DATA_DIR/.limits/, written
atomically. No database, so no migration is needed; a missing file means
"inherit the panel defaults", which is exactly the phase-2 behaviour.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from dataclasses import asdict, dataclass, field
from pathlib import Path

MB = 1024 * 1024

# hard ceilings so a typo cannot ask for a 4 TB quota
MAX_MEMORY_MB = 1024 * 1024
MAX_CPU_SECONDS = 86400 * 7
MAX_NPROC = 4096
MAX_NOFILE = 65536
MAX_DISK_MB = 1024 * 1024


class LimitError(Exception):
    """A rejected limit value."""


@dataclass
class ProjectLimits:
    """Ceilings for one project. 0 means "not set" for every field."""
    memory_mb: int = 0
    cpu_seconds: int = 0
    nproc: int = 0
    nofile: int = 0
    disk_mb: int = 0
    # isolation is a separate axis: a project may run in its own container
    isolation: str = "process"        # process | docker
    image: str = ""                   # container image, from the allowlist
    network: bool = False             # containers get no network by default

    def to_dict(self) -> dict:
        return asdict(self)

    @property
    def any_os_limit(self) -> bool:
        return bool(self.memory_mb or self.cpu_seconds or self.nproc or self.nofile)

    @property
    def disk_bytes(self) -> int:
        return self.disk_mb * MB


def _int_field(value, name: str, maximum: int) -> int:
    if value is None or value == "":
        return 0
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        raise LimitError("%s must be a whole number" % name)
    if parsed < 0:
        raise LimitError("%s cannot be negative" % name)
    if parsed > maximum:
        raise LimitError("%s cannot exceed %d" % (name, maximum))
    return parsed


def validate(data: dict) -> ProjectLimits:
    """Build a ProjectLimits from untrusted form/JSON input."""
    isolation = str(data.get("isolation") or "process").strip().lower()
    if isolation not in ("process", "docker"):
        raise LimitError("isolation must be 'process' or 'docker'")
    network = data.get("network", False)
    if isinstance(network, str):
        network = network.strip().lower() in ("1", "true", "on", "yes")
    return ProjectLimits(
        memory_mb=_int_field(data.get("memory_mb"), "memory_mb", MAX_MEMORY_MB),
        cpu_seconds=_int_field(data.get("cpu_seconds"), "cpu_seconds", MAX_CPU_SECONDS),
        nproc=_int_field(data.get("nproc"), "nproc", MAX_NPROC),
        nofile=_int_field(data.get("nofile"), "nofile", MAX_NOFILE),
        disk_mb=_int_field(data.get("disk_mb"), "disk_mb", MAX_DISK_MB),
        isolation=isolation,
        image=str(data.get("image") or "").strip()[:120],
        network=bool(network),
    )


class LimitStore:
    """One JSON file per project, written atomically."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, name: str) -> Path:
        safe = "".join(c for c in name if c.isalnum() or c in "-_")[:80] or "project"
        return self.root / (safe + ".json")

    def load(self, name: str) -> ProjectLimits:
        try:
            raw = self._path(name).read_text(encoding="utf-8")
        except OSError:
            return ProjectLimits()
        try:
            data = json.loads(raw)
        except ValueError:
            return ProjectLimits()
        known = {f for f in ProjectLimits.__dataclass_fields__}
        clean = {k: v for k, v in data.items() if k in known}
        try:
            return validate(clean)
        except LimitError:
            return ProjectLimits()

    def save(self, name: str, limits: ProjectLimits) -> None:
        path = self._path(name)
        fd, tmp = tempfile.mkstemp(dir=str(self.root), prefix=".lim-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(limits.to_dict(), fh)
            os.replace(tmp, path)
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def delete(self, name: str) -> None:
        try:
            self._path(name).unlink(missing_ok=True)
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# disk usage
# --------------------------------------------------------------------------- #

# never counted: the virtualenv is environment, not project content, and it
# would otherwise dominate every quota
_EXCLUDE_DIRS = {".venv", "__pycache__", ".pytest_cache", "node_modules",
                 ".mypy_cache", ".ruff_cache"}


def disk_usage(project_dir: Path) -> dict:
    """Real bytes used by a project, without following symlinks.

    A symlink is counted as its own tiny size, never as its target: a link to
    /etc or to another project must not be able to inflate or hide usage.
    """
    project_dir = Path(project_dir)
    total = 0
    files = 0
    dirs = 0
    links = 0
    errors = 0
    if not project_dir.is_dir():
        return {"bytes": 0, "files": 0, "dirs": 0, "links": 0, "errors": 0}

    stack = [project_dir]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            errors += 1
            continue
        for entry in entries:
            try:
                if entry.is_symlink():
                    links += 1
                    # the link itself, not what it points at
                    try:
                        total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in _EXCLUDE_DIRS:
                        continue
                    dirs += 1
                    stack.append(Path(entry.path))
                    continue
                if entry.is_file(follow_symlinks=False):
                    files += 1
                    total += entry.stat(follow_symlinks=False).st_size
            except OSError:
                errors += 1
    return {"bytes": total, "files": files, "dirs": dirs, "links": links,
            "errors": errors}


def quota_status(project_dir: Path, limits: ProjectLimits) -> dict:
    """Usage against the quota, in the shape the UI needs."""
    usage = disk_usage(project_dir)
    used = usage["bytes"]
    cap = limits.disk_bytes
    return {
        "used_bytes": used,
        "used_mb": round(used / MB, 2),
        "limit_mb": limits.disk_mb,
        "limit_bytes": cap,
        "percent": round(used / cap * 100, 1) if cap else 0.0,
        "enforced": bool(cap),
        "files": usage["files"],
        "links": usage["links"],
        "errors": usage["errors"],
        "exceeded": bool(cap and used > cap),
    }


class QuotaExceeded(Exception):
    """A write would push the project over its disk quota."""


def check_quota(project_dir: Path, limits: ProjectLimits, *, extra_bytes: int = 0) -> None:
    """Raise QuotaExceeded when `extra_bytes` more would break the quota."""
    if not limits.disk_bytes:
        return
    used = disk_usage(project_dir)["bytes"]
    if used + max(0, extra_bytes) > limits.disk_bytes:
        raise QuotaExceeded(
            "project disk quota exceeded: %s used of %s, this write needs %s more"
            % (_fmt(used), _fmt(limits.disk_bytes), _fmt(extra_bytes)))


def _fmt(num: int) -> str:
    for unit, size in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if num >= size:
            return "%.1f %s" % (num / size, unit)
    return "%d B" % num


# --------------------------------------------------------------------------- #
# what the platform can actually enforce
# --------------------------------------------------------------------------- #


def capabilities() -> dict:
    """Honest answer to "which limits are real on this machine?".

    Reported per limit so the UI never claims a control it does not have.
    """
    is_windows = os.name == "nt"
    docker = docker_available()
    return {
        "platform": "windows" if is_windows else "posix",
        "memory": {
            "supported": True,
            "mechanism": "job object" if is_windows else "rlimit (RLIMIT_AS)",
        },
        "cpu_time": {
            "supported": True,
            "mechanism": "job object" if is_windows else "rlimit (RLIMIT_CPU)",
        },
        "cpu_share": {
            "supported": False,
            "reason": "a CPU percentage needs cgroups; rlimits cap total CPU "
                      "time, not a share. Use Docker isolation for this.",
        },
        "processes": {
            "supported": True,
            "mechanism": "job object" if is_windows else "rlimit (RLIMIT_NPROC)",
        },
        "open_files": {
            "supported": not is_windows,
            "mechanism": "rlimit (RLIMIT_NOFILE)" if not is_windows else "",
            "reason": "" if not is_windows else
                      "Windows has no per-process file-handle rlimit",
        },
        "disk_quota": {
            "supported": True,
            "mechanism": "enforced at upload, extraction and write boundaries",
            "caveat": "not a filesystem quota: code the project runs can write "
                      "past it until the next check",
        },
        "isolation": {
            "docker": docker,
            "process": True,
            "reason": "" if docker else
                      "Docker is not installed or not reachable, so projects "
                      "run as plain processes on the host and are NOT isolated "
                      "from each other's files",
        },
    }


def docker_available() -> bool:
    """True only when a Docker daemon actually answers.

    Checking for the binary is not enough: the CLI can exist with no daemon.
    """
    exe = shutil.which("docker")
    if not exe:
        return False
    try:
        import subprocess
        result = subprocess.run([exe, "info", "--format", "{{.ServerVersion}}"],
                                capture_output=True, text=True, timeout=5)
        return result.returncode == 0 and bool(result.stdout.strip())
    except Exception:
        return False
