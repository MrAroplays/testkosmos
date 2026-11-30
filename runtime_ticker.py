"""
The background ticker that drives schedules and threshold checks.

One daemon thread, started with the panel. It does two things on each tick:

  1. fires due schedules, claiming each one atomically first;
  2. samples every project and raises or clears threshold alerts.

Why a thread and not a separate process: the supervisor owns the project
processes in memory, so a second process could not start or stop them. The
panel runs a single worker (gunicorn --workers 1 --threads 8) for exactly
this reason, so one ticker exists.

The ticker is deliberately dumb about restarting: it never starts a process
itself except through the `start` callback the panel provides, so limits,
environment and logging all still apply.
"""

from __future__ import annotations

import threading
import time
import traceback

import alerts
import history
import monitor
import projectlimits
import restartpolicy
import scheduler


class Ticker:
    """Periodic scheduler + monitor loop."""

    def __init__(self, *, start_project, list_projects, project_dir, root,
                 interval: float = 5.0, on_run=None):
        self._start_project = start_project
        self._list_projects = list_projects
        self._project_dir = project_dir
        self._root = root
        self._interval = max(1.0, float(interval))
        self._on_run = on_run
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.last_tick: float | None = None
        self.last_error: str = ""
        self.ticks = 0

    # -- lifecycle --------------------------------------------------------
    def start(self) -> None:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(target=self._loop, daemon=True,
                                            name="aropy-ticker")
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        thread = self._thread
        if thread:
            thread.join(timeout=timeout)
        self._thread = None

    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # -- loop -------------------------------------------------------------
    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
            except Exception:
                self.last_error = traceback.format_exc()[-1500:]
            self._stop.wait(self._interval)

    def tick(self) -> dict:
        """One pass. Public so tests can drive it without waiting."""
        fired = self.fire_due()
        checked = self.check_thresholds()
        self.last_tick = time.time()
        self.ticks += 1
        return {"fired": fired, "checked": checked}

    # -- schedules --------------------------------------------------------
    def fire_due(self) -> list[dict]:
        fired = []
        scheduler.release_stale()
        for sched in scheduler.due():
            if not scheduler.claim(sched["id"]):
                # another ticker won the claim: this is the duplicate guard
                continue
            fired.append(self._run_schedule(sched))
        return fired

    def _run_schedule(self, sched: dict) -> dict:
        project = sched["project"]
        run_id = scheduler.start_run(sched["id"], project, trigger="schedule")
        status, detail, code = "failed", "", None
        try:
            pdir = self._project_dir(project)
            if pdir is None:
                detail = "project no longer exists"
            else:
                started = self._start_project(project, sched.get("entry") or None)
                if started:
                    status, detail = "started", "process started"
                else:
                    detail = "project did not start (already running or failed)"
                    # already running is not a failure of the schedule
                    status = "skipped"
        except Exception as exc:
            detail = str(exc)[:800]
            code = None
        finally:
            nxt = None
            try:
                nxt = scheduler.compute_next(sched["kind"], sched["spec"])
                if sched["kind"] == "once":
                    nxt = None
            except Exception:
                nxt = None
            scheduler.release(sched["id"], status=status, next_run_at=nxt)
            if sched["kind"] == "once":
                # a one-shot schedule disables itself after it fires
                scheduler.update(sched["id"], enabled=False)
            scheduler.finish_run(run_id, status=status, exit_code=code,
                                 detail=detail)
            scheduler.prune_runs()
        if self._on_run:
            try:
                self._on_run(project, sched, status, detail)
            except Exception:
                pass
        return {"schedule": sched["id"], "project": project, "status": status,
                "detail": detail}

    # -- thresholds -------------------------------------------------------
    def check_thresholds(self) -> int:
        raised = 0
        host = monitor.host_metrics(self._root)
        raised += len(alerts.system_thresholds(
            disk_percent=host.get("disk_percent"),
            memory_percent=host.get("memory_percent")))
        # one host sample per tick, so the dashboard chart has a real series
        history.history.add_host(host)
        for item in self._list_projects():
            try:
                limits = item.get("limits") or projectlimits.ProjectLimits()
                metrics = monitor.project_metrics(
                    item["name"], item["dir"], pid=item.get("pid") or 0,
                    state=item.get("state") or "stopped",
                    started_at=item.get("started_at"), limits=limits)
                history.history.add_project(item["name"], metrics)
                disk = metrics.get("disk") or {}
                raised += len(alerts.check_thresholds(
                    item["name"],
                    memory_mb=metrics.get("memory_mb"),
                    memory_limit_mb=limits.memory_mb or None,
                    disk_percent=disk.get("percent") if disk.get("enforced") else None,
                    disk_limit_mb=limits.disk_mb or None,
                    cpu_percent=metrics.get("cpu_percent"),
                    cpu_seconds_limit=limits.cpu_seconds or None))
            except Exception:
                continue
        return raised
