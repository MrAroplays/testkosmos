"""
Rolling history of real measurements, for the dashboard charts.

The charts need a series, and a series must come from somewhere real. This
module is that somewhere: the runtime ticker appends one sample per tick, and
the dashboard reads the buffer back. Nothing here invents a value.

Two rules, both inherited from monitor.py:

  * a measurement that could not be taken is None, never 0. A stopped project
    has no CPU figure, so its point is None and the chart draws a gap rather
    than a line along the floor.
  * the buffer is bounded. It holds SAMPLES points and drops the oldest, so a
    panel left running for a month uses the same memory as one left running
    for an hour.

The buffer is in-process and therefore lost on restart. That is deliberate:
it is a live view, not a record. Durable history belongs in the database
(schedules, runs, alerts), and this module does not duplicate that.
"""

from __future__ import annotations

import threading
import time
from collections import deque

# 120 samples at the default 5s tick is ten minutes of history: enough to see
# a spike, small enough to keep the payload light.
SAMPLES = 120


class SampleBuffer:
    """A bounded, thread-safe ring of host and per-project samples."""

    def __init__(self, size: int = SAMPLES):
        self._size = max(2, int(size))
        self._lock = threading.Lock()
        self._host = deque(maxlen=self._size)
        self._projects: dict[str, deque] = {}

    # -- writing ----------------------------------------------------------
    def add_host(self, metrics: dict, at: float | None = None) -> None:
        point = {
            "t": round(at if at is not None else time.time(), 3),
            "cpu": metrics.get("cpu_percent"),
            "mem": metrics.get("memory_percent"),
            "disk": metrics.get("disk_percent"),
        }
        with self._lock:
            self._host.append(point)

    def add_project(self, name: str, metrics: dict, at: float | None = None) -> None:
        point = {
            "t": round(at if at is not None else time.time(), 3),
            "cpu": metrics.get("cpu_percent"),
            "mem": metrics.get("memory_mb"),
            "state": metrics.get("state"),
        }
        with self._lock:
            buf = self._projects.get(name)
            if buf is None:
                buf = deque(maxlen=self._size)
                self._projects[name] = buf
            buf.append(point)

    def add_snapshot(self, snapshot: dict, at: float | None = None) -> None:
        """Record one monitor.snapshot() payload in a single call."""
        stamp = at if at is not None else snapshot.get("generated_at") or time.time()
        self.add_host(snapshot.get("host") or {}, at=stamp)
        for row in snapshot.get("projects") or []:
            name = row.get("project")
            if name:
                self.add_project(name, row, at=stamp)

    # -- reading ----------------------------------------------------------
    def host(self) -> list[dict]:
        with self._lock:
            return list(self._host)

    def project(self, name: str) -> list[dict]:
        with self._lock:
            return list(self._projects.get(name) or ())

    def projects(self) -> list[str]:
        with self._lock:
            return sorted(self._projects)

    def latest(self) -> dict | None:
        with self._lock:
            return self._host[-1] if self._host else None

    def clear(self) -> None:
        with self._lock:
            self._host.clear()
            self._projects.clear()

    def drop_project(self, name: str) -> None:
        with self._lock:
            self._projects.pop(name, None)

    def stats(self) -> dict:
        """Small summary the UI can show without walking the series."""
        with self._lock:
            host = list(self._host)
            counts = {k: len(v) for k, v in self._projects.items()}
        cpus = [p["cpu"] for p in host if p.get("cpu") is not None]
        mems = [p["mem"] for p in host if p.get("mem") is not None]
        return {
            "samples": len(host),
            "capacity": self._size,
            "projects": counts,
            "window_seconds": (round(host[-1]["t"] - host[0]["t"], 1)
                               if len(host) > 1 else 0),
            "cpu_avg": round(sum(cpus) / len(cpus), 1) if cpus else None,
            "cpu_max": round(max(cpus), 1) if cpus else None,
            "mem_avg": round(sum(mems) / len(mems), 1) if mems else None,
            "mem_max": round(max(mems), 1) if mems else None,
        }


# the panel-wide buffer, imported by app.py and fed by the ticker
history = SampleBuffer()
