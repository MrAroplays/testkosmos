"""
Alerts: crash, unexpected stop, and resource threshold breaches.

The hard part of alerting is not raising one, it is not raising the same one
four hundred times. Two mechanisms do that:

  * `dedupe_key` is unique among *open* alerts (a partial unique index in the
    schema). A second alert with the same key while the first is still open is
    folded into it: the count goes up, the timestamp refreshes, no new row.
  * Once an alert is resolved, the same key can raise again. That is what you
    want: the disk filled up again after you cleared it.

Threshold alerts are evaluated from real measurements. When a measurement is
unavailable (no psutil, process gone, container not running) the value is
None and no threshold alert is raised: "unknown" is never treated as zero.
"""

from __future__ import annotations

import time

import db

SEVERITIES = ("info", "warn", "critical")

# kinds
CRASH = "crash"
UNEXPECTED_STOP = "unexpected_stop"
RESTART_LIMIT = "restart_limit"
MEMORY = "memory"
DISK = "disk"
CPU = "cpu"
QUOTA = "quota"


class AlertError(Exception):
    """A rejected alert operation."""


def raise_alert(project: str, kind: str, message: str, *, severity: str = "warn",
                dedupe_key: str = "") -> dict:
    """Record an alert, folding it into an open one with the same key."""
    severity = severity if severity in SEVERITIES else "warn"
    key = dedupe_key or "%s:%s" % (project or "-", kind)
    now = time.time()
    c = db.conn()
    existing = c.execute(
        "SELECT * FROM alerts WHERE dedupe_key = ? AND resolved_at IS NULL",
        (key,)).fetchone()
    if existing is not None:
        # already open: refresh it instead of adding noise
        c.execute(
            "UPDATE alerts SET created_at = ?, message = ?, severity = ?"
            " WHERE id = ?", (now, message[:1000], severity, existing["id"]))
        return dict(c.execute("SELECT * FROM alerts WHERE id = ?",
                              (existing["id"],)).fetchone())
    cur = c.execute(
        "INSERT INTO alerts (project, kind, severity, message, dedupe_key,"
        " created_at) VALUES (?,?,?,?,?,?)",
        (project or "", kind[:40], severity, message[:1000], key[:200], now))
    return dict(c.execute("SELECT * FROM alerts WHERE id = ?",
                          (cur.lastrowid,)).fetchone())


def resolve(alert_id: int, *, by: str = "user") -> bool:
    cur = db.conn().execute(
        "UPDATE alerts SET resolved_at = ?, resolved_by = ?"
        " WHERE id = ? AND resolved_at IS NULL",
        (time.time(), by[:60], alert_id))
    return cur.rowcount == 1


def resolve_key(dedupe_key: str, *, by: str = "auto") -> bool:
    """Resolve an open alert by key, used when the condition clears."""
    cur = db.conn().execute(
        "UPDATE alerts SET resolved_at = ?, resolved_by = ?"
        " WHERE dedupe_key = ? AND resolved_at IS NULL",
        (time.time(), by[:60], dedupe_key))
    return cur.rowcount == 1


def resolve_all(project: str | None = None, *, by: str = "user") -> int:
    c = db.conn()
    if project:
        cur = c.execute(
            "UPDATE alerts SET resolved_at = ?, resolved_by = ?"
            " WHERE resolved_at IS NULL AND project = ?",
            (time.time(), by[:60], project))
    else:
        cur = c.execute(
            "UPDATE alerts SET resolved_at = ?, resolved_by = ?"
            " WHERE resolved_at IS NULL", (time.time(), by[:60]))
    return cur.rowcount


def list_alerts(project: str | None = None, *, open_only: bool = False,
                limit: int = 100) -> list[dict]:
    limit = max(1, min(int(limit or 100), 500))
    c = db.conn()
    where = []
    params: list = []
    if project:
        where.append("project = ?")
        params.append(project)
    if open_only:
        where.append("resolved_at IS NULL")
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    rows = c.execute("SELECT * FROM alerts%s ORDER BY created_at DESC LIMIT ?"
                     % clause, params + [limit]).fetchall()
    out = []
    for row in rows:
        d = dict(row)
        d["open"] = d.get("resolved_at") is None
        out.append(d)
    return out


def open_count(project: str | None = None) -> int:
    c = db.conn()
    if project:
        row = c.execute("SELECT COUNT(*) AS n FROM alerts WHERE resolved_at IS"
                        " NULL AND project = ?", (project,)).fetchone()
    else:
        row = c.execute("SELECT COUNT(*) AS n FROM alerts WHERE resolved_at IS"
                        " NULL").fetchone()
    return int(row["n"]) if row else 0


def get(alert_id: int) -> dict | None:
    row = db.conn().execute("SELECT * FROM alerts WHERE id = ?",
                            (alert_id,)).fetchone()
    if row is None:
        return None
    d = dict(row)
    d["open"] = d.get("resolved_at") is None
    return d


# --------------------------------------------------------------------------- #
# the checks
# --------------------------------------------------------------------------- #


def on_crash(project: str, exit_code, log_tail: str = "") -> dict:
    return raise_alert(
        project, CRASH,
        "process crashed with exit code %s" % exit_code,
        severity="critical",
        dedupe_key="%s:%s:%s" % (project, CRASH, exit_code))


def on_unexpected_stop(project: str, exit_code) -> dict:
    return raise_alert(
        project, UNEXPECTED_STOP,
        "process stopped unexpectedly with exit code %s" % exit_code,
        severity="warn",
        dedupe_key="%s:%s" % (project, UNEXPECTED_STOP))


def on_restart_limit(project: str, attempts: int, window: float) -> dict:
    return raise_alert(
        project, RESTART_LIMIT,
        "restart limit reached: %d attempts in %ds, giving up"
        % (attempts, int(window)),
        severity="critical",
        dedupe_key="%s:%s" % (project, RESTART_LIMIT))


def check_thresholds(project: str, *, memory_mb, memory_limit_mb,
                     disk_percent, disk_limit_mb, cpu_percent,
                     cpu_seconds_limit) -> list[dict]:
    """Raise threshold alerts from real measurements.

    Every measurement may be None, which means "not available". None never
    becomes 0 and never triggers an alert.
    """
    raised = []
    if memory_mb is not None and memory_limit_mb:
        ratio = memory_mb / float(memory_limit_mb) if memory_limit_mb else 0
        if ratio >= 0.9:
            raised.append(raise_alert(
                project, MEMORY,
                "memory at %.0f%% of its %d MB limit (%.0f MB)"
                % (ratio * 100, memory_limit_mb, memory_mb),
                severity="critical" if ratio >= 0.99 else "warn",
                dedupe_key="%s:%s" % (project, MEMORY)))
        elif ratio < 0.75:
            resolve_key("%s:%s" % (project, MEMORY), by="auto")
    if disk_percent is not None and disk_limit_mb:
        if disk_percent >= 90:
            raised.append(raise_alert(
                project, QUOTA,
                "disk at %.0f%% of its %d MB quota" % (disk_percent, disk_limit_mb),
                severity="critical" if disk_percent >= 100 else "warn",
                dedupe_key="%s:%s" % (project, QUOTA)))
        elif disk_percent < 75:
            resolve_key("%s:%s" % (project, QUOTA), by="auto")
    if cpu_percent is not None and cpu_percent >= 95:
        raised.append(raise_alert(
            project, CPU,
            "CPU at %.0f%%" % cpu_percent,
            severity="warn",
            dedupe_key="%s:%s" % (project, CPU)))
    elif cpu_percent is not None and cpu_percent < 70:
        resolve_key("%s:%s" % (project, CPU), by="auto")
    return raised


def system_thresholds(*, disk_percent, memory_percent) -> list[dict]:
    """Panel-wide thresholds, not tied to a project."""
    raised = []
    if disk_percent is not None and disk_percent >= 90:
        raised.append(raise_alert(
            "", DISK, "host disk at %.0f%%" % disk_percent,
            severity="critical" if disk_percent >= 95 else "warn",
            dedupe_key="host:%s" % DISK))
    elif disk_percent is not None and disk_percent < 80:
        resolve_key("host:%s" % DISK, by="auto")
    if memory_percent is not None and memory_percent >= 95:
        raised.append(raise_alert(
            "", MEMORY, "host memory at %.0f%%" % memory_percent,
            severity="warn", dedupe_key="host:%s" % MEMORY))
    elif memory_percent is not None and memory_percent < 85:
        resolve_key("host:%s" % MEMORY, by="auto")
    return raised
