"""
Scheduled project runs.

Three schedule kinds:

  once      spec is an ISO-8601 local timestamp; fires once, then disables
  interval  spec is a number of seconds; fires every N seconds
  cron      spec is a 5-field cron expression (minute hour dom month dow)

Durability and duplicate prevention are the interesting parts:

  * Schedules live in SQLite, so they survive a panel restart.
  * `next_run_at` is stored, not recomputed from "now" on every tick, so a
    panel that was down for an hour does not silently skip or double-fire.
  * A run is claimed with a conditional UPDATE ... WHERE running = 0. SQLite
    serialises writers, so exactly one ticker wins the claim even if several
    threads (or a second panel process) tick at the same moment. This is what
    stops the same job running twice.
  * A claim older than CLAIM_TIMEOUT is treated as stale and can be taken
    again, so a panel that died mid-run does not lock a schedule forever.

Cron is implemented here rather than pulled from a package: it is ~60 lines,
the dependency would be the only new one in the project, and the matching
rules are easy to test exhaustively.
"""

from __future__ import annotations

import datetime as _dt
import time
from dataclasses import dataclass

import db

KINDS = ("once", "interval", "cron")
CLAIM_TIMEOUT = 6 * 3600.0        # a claim older than this is stale
MIN_INTERVAL = 10.0               # refuse a schedule that fires faster than this


class ScheduleError(Exception):
    """A rejected schedule definition."""


# --------------------------------------------------------------------------- #
# cron
# --------------------------------------------------------------------------- #

_FIELDS = (
    ("minute", 0, 59),
    ("hour", 0, 23),
    ("day of month", 1, 31),
    ("month", 1, 12),
    # 0 = Sunday; 7 is also accepted as Sunday by every cron implementation,
    # so the range has to allow it and the normalisation below folds it to 0
    ("day of week", 0, 7),
)


def _parse_field(text: str, low: int, high: int, name: str) -> set[int]:
    values: set[int] = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            raise ScheduleError("empty %s field" % name)
        step = 1
        if "/" in part:
            part, step_text = part.split("/", 1)
            if not step_text.isdigit() or int(step_text) <= 0:
                raise ScheduleError("bad step in %s: %s" % (name, text))
            step = int(step_text)
        if part == "*":
            start, end = low, high
        elif "-" in part:
            a, b = part.split("-", 1)
            if not a.isdigit() or not b.isdigit():
                raise ScheduleError("bad range in %s: %s" % (name, text))
            start, end = int(a), int(b)
        else:
            if not part.isdigit():
                raise ScheduleError("bad value in %s: %s" % (name, text))
            start = end = int(part)
        if start < low or end > high or start > end:
            raise ScheduleError("%s out of range (%d-%d): %s"
                                % (name, low, high, text))
        values.update(range(start, end + 1, step))
    return values


@dataclass(frozen=True)
class Cron:
    minutes: frozenset
    hours: frozenset
    days: frozenset
    months: frozenset
    weekdays: frozenset
    dom_restricted: bool
    dow_restricted: bool

    def matches(self, when: _dt.datetime) -> bool:
        if when.minute not in self.minutes:
            return False
        if when.hour not in self.hours:
            return False
        if when.month not in self.months:
            return False
        # cron's odd rule: when both day-of-month and day-of-week are
        # restricted, either one matching is enough
        dom_ok = when.day in self.days
        dow_ok = (when.isoweekday() % 7) in self.weekdays
        if self.dom_restricted and self.dow_restricted:
            return dom_ok or dow_ok
        if self.dom_restricted:
            return dom_ok
        if self.dow_restricted:
            return dow_ok
        return True


def parse_cron(expr: str) -> Cron:
    parts = (expr or "").split()
    if len(parts) != 5:
        raise ScheduleError("cron needs 5 fields (minute hour day month weekday)")
    sets = []
    for (name, low, high), text in zip(_FIELDS, parts):
        sets.append(_parse_field(text, low, high, name))
    weekdays = {0 if v == 7 else v for v in sets[4]}
    return Cron(
        minutes=frozenset(sets[0]),
        hours=frozenset(sets[1]),
        days=frozenset(sets[2]),
        months=frozenset(sets[3]),
        weekdays=frozenset(weekdays),
        dom_restricted=parts[2].strip() != "*",
        dow_restricted=parts[4].strip() != "*",
    )


def next_cron_time(expr: str, after: _dt.datetime | None = None,
                   limit_days: int = 366 * 4) -> float:
    """The next fire time strictly after `after`, as a unix timestamp."""
    cron = parse_cron(expr)
    start = (after or _dt.datetime.now()).replace(second=0, microsecond=0)
    start += _dt.timedelta(minutes=1)
    cursor = start
    for _ in range(limit_days * 24 * 60):
        if cron.matches(cursor):
            return cursor.timestamp()
        cursor += _dt.timedelta(minutes=1)
    raise ScheduleError("cron expression never fires: %s" % expr)


# --------------------------------------------------------------------------- #
# schedule definitions
# --------------------------------------------------------------------------- #


def validate(kind: str, spec: str) -> tuple[str, str]:
    """Normalise and check a schedule. Returns (kind, spec)."""
    kind = (kind or "").strip().lower()
    spec = (spec or "").strip()
    if kind not in KINDS:
        raise ScheduleError("kind must be one of: %s" % ", ".join(KINDS))
    if not spec:
        raise ScheduleError("a schedule needs a time")
    if kind == "interval":
        try:
            seconds = float(spec)
        except ValueError:
            raise ScheduleError("interval must be a number of seconds")
        if seconds < MIN_INTERVAL:
            raise ScheduleError("interval cannot be shorter than %d seconds"
                                % MIN_INTERVAL)
        return kind, str(int(seconds))
    if kind == "cron":
        parse_cron(spec)
        return kind, " ".join(spec.split())
    # once
    try:
        when = _dt.datetime.fromisoformat(spec)
    except ValueError:
        raise ScheduleError("time must look like 2026-11-30T14:30")
    return kind, when.isoformat(timespec="minutes")


def compute_next(kind: str, spec: str, *, after: float | None = None,
                 first: bool = False) -> float | None:
    """When this schedule should next fire, or None when it never will again."""
    now = time.time() if after is None else after
    if kind == "once":
        when = _dt.datetime.fromisoformat(spec).timestamp()
        if first:
            return when
        return None if when <= now else when
    if kind == "interval":
        seconds = float(spec)
        if first:
            return now + seconds
        return now + seconds
    if kind == "cron":
        return next_cron_time(spec, _dt.datetime.fromtimestamp(now))
    raise ScheduleError("unknown kind: %s" % kind)


def describe(kind: str, spec: str) -> str:
    if kind == "once":
        return "once at %s" % spec
    if kind == "interval":
        return "every %s seconds" % spec
    return "cron %s" % spec


# --------------------------------------------------------------------------- #
# storage
# --------------------------------------------------------------------------- #


def _row_to_dict(row) -> dict:
    d = dict(row)
    d["enabled"] = bool(d.get("enabled"))
    d["running"] = bool(d.get("running"))
    return d


def create(project: str, kind: str, spec: str, *, name: str = "",
           entry: str = "", enabled: bool = True) -> int:
    kind, spec = validate(kind, spec)
    now = time.time()
    nxt = compute_next(kind, spec, after=now, first=True)
    c = db.conn()
    cur = c.execute(
        "INSERT INTO schedules (project, name, kind, spec, entry, enabled,"
        " created_at, next_run_at) VALUES (?,?,?,?,?,?,?,?)",
        (project, name[:120], kind, spec, entry[:260], 1 if enabled else 0,
         now, nxt))
    return int(cur.lastrowid)


def update(schedule_id: int, *, kind: str | None = None,
           spec: str | None = None, name: str | None = None,
           entry: str | None = None, enabled: bool | None = None) -> bool:
    c = db.conn()
    row = c.execute("SELECT * FROM schedules WHERE id = ?",
                    (schedule_id,)).fetchone()
    if row is None:
        return False
    fields = {}
    new_kind = row["kind"] if kind is None else kind
    new_spec = row["spec"] if spec is None else spec
    if kind is not None or spec is not None:
        new_kind, new_spec = validate(new_kind, new_spec)
        fields["kind"] = new_kind
        fields["spec"] = new_spec
        fields["next_run_at"] = compute_next(new_kind, new_spec, first=True)
    if name is not None:
        fields["name"] = name[:120]
    if entry is not None:
        fields["entry"] = entry[:260]
    if enabled is not None:
        fields["enabled"] = 1 if enabled else 0
        if enabled and fields.get("next_run_at", row["next_run_at"]) is None:
            fields["next_run_at"] = compute_next(new_kind, new_spec, first=True)
    if not fields:
        return True
    assigns = ", ".join("%s = ?" % k for k in fields)
    c.execute("UPDATE schedules SET %s WHERE id = ?" % assigns,
              list(fields.values()) + [schedule_id])
    return True


def delete(schedule_id: int) -> bool:
    c = db.conn()
    cur = c.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
    return cur.rowcount > 0


def get(schedule_id: int) -> dict | None:
    row = db.conn().execute("SELECT * FROM schedules WHERE id = ?",
                            (schedule_id,)).fetchone()
    return _row_to_dict(row) if row else None


def list_all(project: str | None = None) -> list[dict]:
    c = db.conn()
    if project:
        rows = c.execute("SELECT * FROM schedules WHERE project = ?"
                         " ORDER BY id", (project,)).fetchall()
    else:
        rows = c.execute("SELECT * FROM schedules ORDER BY project, id").fetchall()
    return [_row_to_dict(r) for r in rows]


def due(now: float | None = None) -> list[dict]:
    """Enabled schedules whose time has come and that nobody is running."""
    now = time.time() if now is None else now
    rows = db.conn().execute(
        "SELECT * FROM schedules WHERE enabled = 1 AND running = 0"
        " AND next_run_at IS NOT NULL AND next_run_at <= ?"
        " ORDER BY next_run_at", (now,)).fetchall()
    return [_row_to_dict(r) for r in rows]


def claim(schedule_id: int, now: float | None = None) -> bool:
    """Atomically take ownership of a schedule. Exactly one caller wins.

    The WHERE clause is the whole point: SQLite serialises writers, so a
    second ticker that arrives at the same instant sees running = 1 and loses.
    """
    now = time.time() if now is None else now
    c = db.conn()
    cur = c.execute(
        "UPDATE schedules SET running = 1, claimed_at = ?"
        " WHERE id = ? AND running = 0 AND enabled = 1",
        (now, schedule_id))
    return cur.rowcount == 1


def release(schedule_id: int, *, status: str, next_run_at: float | None,
            now: float | None = None) -> None:
    now = time.time() if now is None else now
    db.conn().execute(
        "UPDATE schedules SET running = 0, claimed_at = NULL, last_run_at = ?,"
        " last_status = ?, next_run_at = ? WHERE id = ?",
        (now, status[:40], next_run_at, schedule_id))


def release_stale(now: float | None = None) -> int:
    """Free claims left behind by a panel that died mid-run."""
    now = time.time() if now is None else now
    cur = db.conn().execute(
        "UPDATE schedules SET running = 0, claimed_at = NULL"
        " WHERE running = 1 AND (claimed_at IS NULL OR claimed_at < ?)",
        (now - CLAIM_TIMEOUT,))
    return cur.rowcount


# --------------------------------------------------------------------------- #
# run history
# --------------------------------------------------------------------------- #


def start_run(schedule_id: int, project: str, trigger: str = "schedule") -> int:
    cur = db.conn().execute(
        "INSERT INTO schedule_runs (schedule_id, project, trigger, started_at,"
        " status) VALUES (?,?,?,?, 'running')",
        (schedule_id, project, trigger[:20], time.time()))
    return int(cur.lastrowid)


def finish_run(run_id: int, *, status: str, exit_code: int | None = None,
               detail: str = "") -> None:
    db.conn().execute(
        "UPDATE schedule_runs SET finished_at = ?, status = ?, exit_code = ?,"
        " detail = ? WHERE id = ?",
        (time.time(), status[:30], exit_code, detail[:2000], run_id))


def runs(schedule_id: int | None = None, project: str | None = None,
         limit: int = 50) -> list[dict]:
    limit = max(1, min(int(limit or 50), 500))
    c = db.conn()
    if schedule_id is not None:
        rows = c.execute("SELECT * FROM schedule_runs WHERE schedule_id = ?"
                         " ORDER BY started_at DESC LIMIT ?",
                         (schedule_id, limit)).fetchall()
    elif project:
        rows = c.execute("SELECT * FROM schedule_runs WHERE project = ?"
                         " ORDER BY started_at DESC LIMIT ?",
                         (project, limit)).fetchall()
    else:
        rows = c.execute("SELECT * FROM schedule_runs ORDER BY started_at DESC"
                         " LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def prune_runs(keep_per_schedule: int = 200) -> int:
    """Keep the history bounded without losing recent context."""
    c = db.conn()
    cur = c.execute(
        "DELETE FROM schedule_runs WHERE id NOT IN ("
        "  SELECT id FROM schedule_runs r2 WHERE r2.schedule_id = "
        "  schedule_runs.schedule_id ORDER BY started_at DESC LIMIT ?)",
        (keep_per_schedule,))
    return cur.rowcount
