"""
Restart policy for project processes.

Three modes:

  never       the process stays down when it exits (the phase-2 behaviour)
  always      restart whatever the exit code, including a clean exit
  on_failure  restart only when the exit code is non-zero

Two independent brakes stop an infinite restart loop:

  1. max_attempts inside window_seconds. Both are per project and both are
     stored in SQLite, so a panel restart does not reset the counter and hand
     a crash-looping project a fresh budget.
  2. A growing delay between attempts (delay_seconds * 2**attempt, capped),
     so a project that crashes instantly does not spin the CPU.

The policy never starts a process itself: it calls the same `start` callback
the UI uses, which goes through the existing Supervisor. That keeps one owner
of processes and one place where limits, env and logging are applied.
"""

from __future__ import annotations

import threading
import time

import db

MODES = ("never", "always", "on_failure")
MAX_DELAY = 300.0
MAX_ATTEMPTS_CEILING = 100


class PolicyError(Exception):
    """A rejected restart policy."""


def validate(mode: str, delay_seconds, max_attempts, window_seconds) -> dict:
    mode = (mode or "never").strip().lower()
    if mode not in MODES:
        raise PolicyError("mode must be one of: %s" % ", ".join(MODES))
    try:
        delay = float(delay_seconds if delay_seconds not in ("", None) else 3)
    except (TypeError, ValueError):
        raise PolicyError("delay must be a number of seconds")
    if delay < 0 or delay > MAX_DELAY:
        raise PolicyError("delay must be between 0 and %d seconds" % int(MAX_DELAY))
    try:
        attempts = int(max_attempts if max_attempts not in ("", None) else 5)
    except (TypeError, ValueError):
        raise PolicyError("max attempts must be a whole number")
    if attempts < 0 or attempts > MAX_ATTEMPTS_CEILING:
        raise PolicyError("max attempts must be between 0 and %d"
                          % MAX_ATTEMPTS_CEILING)
    try:
        window = float(window_seconds if window_seconds not in ("", None) else 600)
    except (TypeError, ValueError):
        raise PolicyError("window must be a number of seconds")
    if window < 0:
        raise PolicyError("window cannot be negative")
    return {"mode": mode, "delay_seconds": delay, "max_attempts": attempts,
            "window_seconds": window}


def get(project: str) -> dict:
    row = db.conn().execute("SELECT * FROM restart_policies WHERE project = ?",
                            (project,)).fetchone()
    if row is None:
        return {"project": project, "mode": "never", "delay_seconds": 3.0,
                "max_attempts": 5, "window_seconds": 600.0}
    return dict(row)


def save(project: str, mode: str, delay_seconds, max_attempts,
         window_seconds) -> dict:
    clean = validate(mode, delay_seconds, max_attempts, window_seconds)
    db.conn().execute(
        "INSERT INTO restart_policies (project, mode, delay_seconds,"
        " max_attempts, window_seconds, updated_at) VALUES (?,?,?,?,?,?)"
        " ON CONFLICT(project) DO UPDATE SET mode = excluded.mode,"
        " delay_seconds = excluded.delay_seconds,"
        " max_attempts = excluded.max_attempts,"
        " window_seconds = excluded.window_seconds,"
        " updated_at = excluded.updated_at",
        (project, clean["mode"], clean["delay_seconds"], clean["max_attempts"],
         clean["window_seconds"], time.time()))
    return get(project)


def should_restart(project: str, exit_code, *, state: str = "") -> tuple[bool, str]:
    """Decide whether this exit earns a restart. Returns (yes, reason)."""
    policy = get(project)
    mode = policy["mode"]
    if mode == "never":
        return False, "policy is never"
    if mode == "on_failure":
        if exit_code in (0, None):
            return False, "clean exit and policy is on_failure"
    # mode == always, or on_failure with a real failure code
    if state == "stopped_by_user":
        return False, "stopped by the user"
    attempts = recent_attempts(project, policy["window_seconds"])
    if attempts >= policy["max_attempts"]:
        return False, ("restart limit reached (%d attempts in %ds)"
                       % (attempts, int(policy["window_seconds"])))
    return True, "policy %s" % mode


def recent_attempts(project: str, window_seconds: float) -> int:
    since = time.time() - max(0.0, window_seconds)
    row = db.conn().execute(
        "SELECT COUNT(*) AS n FROM restart_attempts"
        " WHERE project = ? AND attempted_at >= ?", (project, since)).fetchone()
    return int(row["n"]) if row else 0


def record_attempt(project: str, exit_code, outcome: str, detail: str = "") -> None:
    db.conn().execute(
        "INSERT INTO restart_attempts (project, attempted_at, exit_code,"
        " outcome, detail) VALUES (?,?,?,?,?)",
        (project, time.time(), exit_code, outcome[:30], detail[:500]))


def attempts(project: str, limit: int = 20) -> list[dict]:
    limit = max(1, min(int(limit or 20), 200))
    rows = db.conn().execute(
        "SELECT * FROM restart_attempts WHERE project = ?"
        " ORDER BY attempted_at DESC LIMIT ?", (project, limit)).fetchall()
    return [dict(r) for r in rows]


def backoff_delay(project: str) -> float:
    """Delay before the next attempt, growing with the attempts already made."""
    policy = get(project)
    made = recent_attempts(project, policy["window_seconds"])
    if made <= 0:
        return policy["delay_seconds"]
    return min(policy["delay_seconds"] * (2 ** min(made, 8)), MAX_DELAY)


def clear_attempts(project: str) -> None:
    """Called on a deliberate start, so a manual start resets the budget."""
    db.conn().execute("DELETE FROM restart_attempts WHERE project = ?",
                      (project,))


# --------------------------------------------------------------------------- #
# the engine
# --------------------------------------------------------------------------- #


class RestartEngine:
    """Watches process exits and restarts according to each project's policy.

    `start` is the panel's own start function. It is called on a worker thread
    after the delay so a slow dependency install never blocks the exit hook.
    """

    def __init__(self, start, *, on_event=None):
        self._start = start
        self._on_event = on_event
        self._timers: dict[str, threading.Timer] = {}
        self._lock = threading.RLock()
        self._stopped = False

    def stop(self) -> None:
        with self._lock:
            self._stopped = True
            for timer in self._timers.values():
                timer.cancel()
            self._timers.clear()

    def resume(self) -> None:
        with self._lock:
            self._stopped = False

    def cancel(self, project: str) -> None:
        """A manual start or stop wins over a pending restart."""
        with self._lock:
            timer = self._timers.pop(project, None)
        if timer:
            timer.cancel()

    def handle_exit(self, project: str, exit_code, state: str = "") -> None:
        if self._stopped:
            return
        ok, reason = should_restart(project, exit_code, state=state)
        if not ok:
            if get(project)["mode"] != "never":
                record_attempt(project, exit_code, "skipped", reason)
                self._event(project, "skipped", reason)
            return
        delay = backoff_delay(project)
        with self._lock:
            if project in self._timers:
                return          # one pending restart per project, ever
            timer = threading.Timer(delay, self._fire, args=(project, exit_code))
            timer.daemon = True
            self._timers[project] = timer
            timer.start()
        self._event(project, "scheduled", "restarting in %.1fs (%s)" % (delay, reason))

    def _fire(self, project: str, exit_code) -> None:
        with self._lock:
            self._timers.pop(project, None)
            if self._stopped:
                return
        # re-check the budget: time has passed and another exit may have used it
        ok, reason = should_restart(project, exit_code)
        if not ok:
            record_attempt(project, exit_code, "skipped", reason)
            self._event(project, "skipped", reason)
            return
        record_attempt(project, exit_code, "attempted", "")
        try:
            started = self._start(project)
        except Exception as exc:
            record_attempt(project, exit_code, "error", str(exc)[:300])
            self._event(project, "error", str(exc)[:300])
            return
        if started:
            self._event(project, "restarted", "process restarted")
        else:
            record_attempt(project, exit_code, "failed", "start returned false")
            self._event(project, "failed", "start returned false")

    def _event(self, project: str, kind: str, detail: str) -> None:
        if self._on_event:
            try:
                self._on_event(project, kind, detail)
            except Exception:
                pass

    def pending(self) -> list[str]:
        with self._lock:
            return sorted(self._timers)
