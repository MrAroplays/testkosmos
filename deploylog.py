"""
Deployment history for a project.

Every start, stop, restart, crash, dependency install and git import is
recorded as one event, so the panel can answer "what happened, when, and did
it fail" instead of only showing the current state.

Storage is one append-only JSONL file per project under the project's own
.runtime directory. JSONL is used deliberately: appending is atomic enough
for our purposes, a corrupt line costs one event rather than the file, and
the log can be truncated by keeping the last N lines.

The history is bounded: when the file exceeds MAX_EVENTS lines it is
rewritten keeping only the newest half, so it cannot grow forever.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

MAX_EVENTS = 500
KEEP_ON_TRIM = 250

_lock = threading.Lock()

# event kinds
START = "start"
STOP = "stop"
RESTART = "restart"
CRASH = "crash"
EXIT = "exit"
INSTALL = "install"
CLONE = "clone"
PULL = "pull"
BACKUP = "backup"
RESTORE = "restore"
ENV = "env"
TEMPLATE = "template"

# statuses
OK = "ok"
FAILED = "failed"
RUNNING = "running"
INFO = "info"


def _path(project_dir: Path) -> Path:
    d = Path(project_dir) / ".runtime"
    d.mkdir(parents=True, exist_ok=True)
    return d / "deploys.jsonl"


def record(project_dir: Path, kind: str, status: str, message: str = "",
           detail: str = "", *, actor: str = "") -> dict:
    """Append one event. Never raises: history must not break a deploy."""
    event = {
        "ts": time.time(),
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "kind": kind,
        "status": status,
        "message": (message or "")[:500],
        "detail": (detail or "")[:4000],
        "actor": actor[:80],
    }
    try:
        path = _path(project_dir)
        with _lock:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(event, ensure_ascii=False) + "\n")
            _trim(path)
    except OSError:
        pass
    return event


def _trim(path: Path) -> None:
    """Keep the file bounded without losing the newest events."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
        if len(lines) <= MAX_EVENTS:
            return
        keep = lines[-KEEP_ON_TRIM:]
        tmp = path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.writelines(keep)
        os.replace(tmp, path)
    except OSError:
        pass


def read(project_dir: Path, *, limit: int = 100, kind: str = "",
         status: str = "", query: str = "") -> list[dict]:
    """Newest-first events, optionally filtered."""
    try:
        path = _path(project_dir)
        if not path.exists():
            return []
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return []

    events = []
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if kind and ev.get("kind") != kind:
            continue
        if status and ev.get("status") != status:
            continue
        if query:
            q = query.lower()
            hay = " ".join(str(ev.get(k, "")) for k in ("message", "detail", "kind", "status"))
            if q not in hay.lower():
                continue
        events.append(ev)
        if len(events) >= limit:
            break
    return events


def clear(project_dir: Path) -> None:
    try:
        _path(project_dir).write_text("", encoding="utf-8")
    except OSError:
        pass


def summary(project_dir: Path) -> dict:
    """Counts for the UI badge."""
    events = read(project_dir, limit=MAX_EVENTS)
    return {
        "total": len(events),
        "failed": sum(1 for e in events if e.get("status") == FAILED),
        "last": events[0] if events else None,
    }
