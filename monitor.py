"""
Live monitoring for projects and the host.

The contract that matters: a measurement that cannot be taken is None, never
0. A stopped process has no CPU figure, a missing psutil means no memory
figure, and a container that is not running has no uptime. The UI renders
those as "—", and the alert checks skip them, so "unknown" can never look
like "idle" and can never trip a threshold.

Uptime comes from the supervisor's recorded start time, not from the process
object, so it is correct for a process that was re-adopted after a panel
restart.
"""

from __future__ import annotations

import os
import shutil
import time
from pathlib import Path

try:
    import psutil
except ImportError:          # pragma: no cover - psutil is a hard dependency
    psutil = None

import projectlimits


def _proc_tree(pid: int):
    """The process and its children, or None when it is gone."""
    if not pid or not psutil:
        return None
    try:
        proc = psutil.Process(pid)
        if not proc.is_running():
            return None
        return [proc] + proc.children(recursive=True)
    except Exception:
        return None


def project_metrics(name: str, project_dir: Path, *, pid: int, state: str,
                    started_at: float | None, limits) -> dict:
    """One project's live numbers, with None wherever a number is unknown."""
    out = {
        "project": name,
        "state": state,
        "running": state == "running",
        "pid": pid or None,
        "cpu_percent": None,
        "memory_mb": None,
        "processes": None,
        "uptime_seconds": None,
        "disk": None,
        "limits": limits.to_dict() if limits is not None else None,
    }

    if state == "running" and started_at:
        # uptime is wall-clock since the recorded start, so it survives a
        # panel restart that re-adopted the process
        out["uptime_seconds"] = max(0, int(time.time() - started_at))

    tree = _proc_tree(pid) if state == "running" else None
    if tree:
        try:
            # cpu_percent on the first call of a fresh Process object is 0.0
            # and meaningless; sum the tree instead and let the caller poll
            total_cpu = 0.0
            total_rss = 0
            for proc in tree:
                try:
                    total_cpu += proc.cpu_percent(interval=None)
                    total_rss += proc.memory_info().rss
                except Exception:
                    continue
            out["cpu_percent"] = round(total_cpu, 1)
            out["memory_mb"] = round(total_rss / projectlimits.MB, 1)
            out["processes"] = len(tree)
        except Exception:
            pass

    try:
        quota = projectlimits.quota_status(Path(project_dir), limits
                                           or projectlimits.ProjectLimits())
        out["disk"] = quota
    except Exception:
        out["disk"] = None

    return out


def host_metrics(root: Path) -> dict:
    """Panel-wide numbers. None when psutil is unavailable."""
    out = {
        "cpu_percent": None,
        "cores": None,
        "memory_percent": None,
        "memory_used_mb": None,
        "memory_total_mb": None,
        "disk_percent": None,
        "disk_used_gb": None,
        "disk_total_gb": None,
        "load_average": None,
        "platform": "windows" if os.name == "nt" else "posix",
    }
    if psutil:
        try:
            out["cpu_percent"] = round(psutil.cpu_percent(interval=None), 1)
            out["cores"] = psutil.cpu_count() or None
            vm = psutil.virtual_memory()
            out["memory_percent"] = round(vm.percent, 1)
            out["memory_used_mb"] = round(vm.used / projectlimits.MB, 1)
            out["memory_total_mb"] = round(vm.total / projectlimits.MB, 1)
        except Exception:
            pass
        try:
            getloadavg = getattr(psutil, "getloadavg", None)
            if getloadavg:
                out["load_average"] = [round(v, 2) for v in getloadavg()]
        except Exception:
            pass
    try:
        du = shutil.disk_usage(str(root))
        out["disk_percent"] = round(du.used / du.total * 100, 1)
        out["disk_used_gb"] = round(du.used / 1024 ** 3, 2)
        out["disk_total_gb"] = round(du.total / 1024 ** 3, 2)
    except Exception:
        pass
    return out


def snapshot(projects: list[dict], root: Path) -> dict:
    """Everything the monitoring page needs in one payload.

    `projects` is a list of dicts with name, dir, pid, state, started_at,
    limits. Kept as a plain list so the caller decides where the data comes
    from and this module stays testable without a running panel.
    """
    rows = []
    for item in projects:
        rows.append(project_metrics(
            item["name"], item["dir"], pid=item.get("pid") or 0,
            state=item.get("state") or "stopped",
            started_at=item.get("started_at"),
            limits=item.get("limits")))
    return {
        "host": host_metrics(root),
        "projects": rows,
        "generated_at": time.time(),
    }
