"""
Optional Docker isolation for a project.

The panel never talks to the Docker socket itself and never accepts a
user-supplied docker command. It builds one argv from a fixed template, using
only values it has validated, and runs it through the docker CLI.

Hard rules encoded here:

  * the image comes from an allowlist, never from the request;
  * the only host path mounted is the project's own directory, read-write, at
    /app. No other mount is possible, so a container cannot see another
    project or the panel's data directory;
  * the container runs as the panel's uid:gid (so files it writes stay
    owned by the panel and a restore does not hit permission errors), with
    --cap-drop ALL and no-new-privileges;
  * --network defaults to none. A project that needs the network must be
    granted it explicitly, because "reach the internet" is not a safe default
    for untrusted code;
  * memory, cpu and pids limits are passed as docker flags, which are cgroup
    enforced: this is the only path that gives a real CPU *share*;
  * the container name is derived from the project name, so a project can
    only ever manage its own container.

If Docker is not available, every entry point reports that clearly instead of
pretending the project is isolated.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import projectlimits

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")

# Images a project may run. Anything else is refused: pulling an arbitrary
# image is arbitrary code execution with extra steps.
ALLOWED_IMAGES = {
    "python:3.12-slim": "Python 3.12",
    "python:3.11-slim": "Python 3.11",
    "python:3.13-slim": "Python 3.13",
    "node:20-alpine": "Node 20",
    "node:22-alpine": "Node 22",
}

DEFAULT_IMAGE = "python:3.12-slim"
CONTAINER_WORKDIR = "/app"

# flags that would break the isolation guarantees if a user could add them
FORBIDDEN_FLAGS = {
    "--privileged", "--cap-add", "--pid", "--ipc", "--uts", "--userns",
    "--device", "--mount", "--volume", "-v", "--net", "--network=host",
    "--security-opt", "--entrypoint", "--env-file", "--volumes-from",
}


class DockerError(Exception):
    """A refused or failed docker operation, with a user-safe message."""


def available() -> bool:
    return projectlimits.docker_available()


def _docker() -> str:
    exe = shutil.which("docker")
    if not exe:
        raise DockerError("Docker is not installed or not on PATH")
    return exe


def container_name(project: str) -> str:
    """A container name derived from the project, so it cannot be steered."""
    if not NAME_RE.match(project or ""):
        raise DockerError("invalid project name for a container")
    return "aropyhost-%s" % project.lower()


def validate_image(image: str) -> str:
    image = (image or "").strip() or DEFAULT_IMAGE
    if image not in ALLOWED_IMAGES:
        raise DockerError(
            "image '%s' is not allowed. Allowed: %s"
            % (image, ", ".join(sorted(ALLOWED_IMAGES))))
    return image


def _run(args: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess:
    exe = _docker()
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        return subprocess.run([exe] + args, capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        raise DockerError("docker timed out after %ds" % timeout)
    except OSError as exc:
        raise DockerError("cannot run docker: %s" % exc)


def build_run_argv(*, project: str, project_dir: Path, image: str,
                   entry: str, limits, network: bool = False,
                   env: dict | None = None) -> list[str]:
    """The exact argv used to start a project container.

    Kept separate from running it so the shape can be asserted in tests
    without a Docker daemon.
    """
    image = validate_image(image)
    name = container_name(project)
    project_dir = Path(project_dir).resolve()
    if not project_dir.is_dir():
        raise DockerError("project directory does not exist")

    entry = (entry or "").strip()
    if not entry or entry.startswith("-") or ".." in entry.split("/"):
        raise DockerError("invalid entry file for the container")
    # the entry must be a file inside the project, checked before it becomes argv
    target = (project_dir / entry).resolve()
    try:
        target.relative_to(project_dir)
    except ValueError:
        raise DockerError("entry file is outside the project")
    if not target.is_file():
        raise DockerError("entry file does not exist: %s" % entry)

    argv = [
        "run", "--detach",
        "--name", name,
        "--label", "aropyhost.project=%s" % project,
        # the only host path the container can see
        "--volume", "%s:%s" % (project_dir, CONTAINER_WORKDIR),
        "--workdir", CONTAINER_WORKDIR,
        "--network", "bridge" if network else "none",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--init",
        "--rm",
    ]

    # run as the panel's own uid so written files stay owned by the panel
    if os.name != "nt":
        argv += ["--user", "%d:%d" % (os.getuid(), os.getgid())]

    if limits is not None:
        if getattr(limits, "memory_mb", 0):
            argv += ["--memory", "%dm" % limits.memory_mb,
                     "--memory-swap", "%dm" % limits.memory_mb]
        if getattr(limits, "nproc", 0):
            argv += ["--pids-limit", str(limits.nproc)]
        # a CPU share is only expressible with cgroups, which is what this is
        cpu_share = getattr(limits, "cpu_share", 0)
        if cpu_share:
            argv += ["--cpus", str(cpu_share)]

    for key, value in sorted((env or {}).items()):
        key = str(key)
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            continue
        # passed as -e KEY=VALUE, never written to a file on the host
        argv += ["-e", "%s=%s" % (key, value)]

    argv += [image, "python", "-u", entry]
    return argv


def start(*, project: str, project_dir: Path, image: str, entry: str,
          limits, network: bool = False, env: dict | None = None) -> dict:
    """Start the project in its own container. Returns id and name."""
    if not available():
        raise DockerError(
            "Docker is not available on this host, so the project cannot be "
            "isolated in a container. It can still run as a plain process.")
    name = container_name(project)
    # a stale container with this name would block the start
    _run(["rm", "--force", name], timeout=30)
    argv = build_run_argv(project=project, project_dir=project_dir, image=image,
                          entry=entry, limits=limits, network=network, env=env)
    result = _run(argv, timeout=120)
    if result.returncode != 0:
        raise DockerError("docker run failed: %s"
                          % ((result.stderr or result.stdout or "").strip()[-600:]))
    return {"id": result.stdout.strip()[:64], "name": name}


def stop(project: str, *, timeout: int = 10) -> bool:
    if not available():
        return False
    name = container_name(project)
    result = _run(["stop", "--time", str(timeout), name], timeout=timeout + 30)
    return result.returncode == 0


def remove(project: str) -> bool:
    if not available():
        return False
    name = container_name(project)
    result = _run(["rm", "--force", name], timeout=60)
    return result.returncode == 0


def status(project: str) -> dict:
    """Container state for one project, or a clear "not running" answer."""
    if not available():
        return {"available": False, "running": False, "reason": "docker unavailable"}
    name = container_name(project)
    result = _run(["inspect", "--format",
                   "{{.State.Status}}|{{.State.StartedAt}}|{{.Config.Image}}",
                   name], timeout=30)
    if result.returncode != 0:
        return {"available": True, "running": False, "name": name}
    parts = (result.stdout.strip().split("|") + ["", "", ""])[:3]
    return {
        "available": True,
        "running": parts[0] == "running",
        "state": parts[0],
        "started_at": parts[1],
        "image": parts[2],
        "name": name,
    }


def logs(project: str, *, tail: int = 200) -> str:
    if not available():
        return ""
    tail = max(1, min(int(tail or 200), 2000))
    result = _run(["logs", "--tail", str(tail), container_name(project)], timeout=30)
    return (result.stdout or "") + (result.stderr or "")


def allowed_images() -> list[dict]:
    return [{"image": k, "label": v} for k, v in sorted(ALLOWED_IMAGES.items())]
