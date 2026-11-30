"""
SQLite storage for the panel's durable state.

Phase 3 part 2 needs state that survives a restart and supports an atomic
"claim this job" operation, which a JSON file cannot do safely. SQLite is in
the standard library, so this adds no dependency.

Design notes:

  * One connection per thread. Flask serves requests on several threads and
    the scheduler runs on its own, so a single shared connection would raise
    "SQLite objects created in a thread can only be used in that same thread".
  * WAL mode: a reader (the UI) never blocks the scheduler's writer.
  * `busy_timeout` so a brief write collision waits instead of raising.
  * Migrations are versioned and applied inside a transaction. A migration
    that fails rolls back and leaves the previous version intact, so a bad
    upgrade cannot leave a half-migrated database.
  * Every migration is additive: no column is dropped and no table is
    rewritten in place, so an older panel can still read a newer file.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from pathlib import Path

SCHEMA_VERSION = 1

_local = threading.local()
_db_path: Path | None = None
_init_lock = threading.Lock()
_initialised = False
# bumped on every configure(): a thread holding a connection opened against an
# older path must not keep using it
_generation = 0


def configure(path: Path) -> None:
    """Point the module at a database file. Called once by app startup.

    Any connection already open on this thread is closed, and the generation
    is bumped so other threads reopen too. Without this a reconfigured path
    (a test reload, or a panel restarted against a different data dir) would
    keep reading and writing the old file while the new one was never
    migrated.
    """
    global _db_path, _initialised, _generation
    with _init_lock:
        close_thread_connection()
        _db_path = Path(path)
        _db_path.parent.mkdir(parents=True, exist_ok=True)
        _initialised = False
        _generation += 1


def path() -> Path:
    if _db_path is None:
        raise RuntimeError("db.configure() was never called")
    return _db_path


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(path()), timeout=15.0,
                           isolation_level=None)  # explicit transactions
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def conn() -> sqlite3.Connection:
    """The connection for the current thread, opening it on first use."""
    key = (_db_path, _generation)
    existing = getattr(_local, "conn", None)
    if existing is not None and getattr(_local, "key", None) == key:
        return existing
    if existing is not None:
        # opened against a previous path: it must not be reused
        try:
            existing.close()
        except Exception:
            pass
        _local.conn = None
    c = _connect()
    _local.conn = c
    _local.key = key
    return c


def close_thread_connection() -> None:
    c = getattr(_local, "conn", None)
    if c is not None:
        try:
            c.close()
        except Exception:
            pass
        _local.conn = None
        _local.key = None


# --------------------------------------------------------------------------- #
# migrations
# --------------------------------------------------------------------------- #

_MIGRATIONS: list[tuple[int, str]] = [
    (1, """
    CREATE TABLE IF NOT EXISTS schedules (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        project      TEXT    NOT NULL,
        name         TEXT    NOT NULL DEFAULT '',
        kind         TEXT    NOT NULL,              -- once | interval | cron
        spec         TEXT    NOT NULL,              -- ISO time | seconds | cron
        entry        TEXT    NOT NULL DEFAULT '',
        enabled      INTEGER NOT NULL DEFAULT 1,
        created_at   REAL    NOT NULL,
        next_run_at  REAL,
        last_run_at  REAL,
        last_status  TEXT    NOT NULL DEFAULT '',
        running      INTEGER NOT NULL DEFAULT 0,    -- claim flag
        claimed_at   REAL
    );
    CREATE INDEX IF NOT EXISTS idx_schedules_due
        ON schedules (enabled, next_run_at);

    CREATE TABLE IF NOT EXISTS schedule_runs (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        schedule_id  INTEGER NOT NULL,
        project      TEXT    NOT NULL,
        trigger      TEXT    NOT NULL DEFAULT 'schedule',
        started_at   REAL    NOT NULL,
        finished_at  REAL,
        status       TEXT    NOT NULL DEFAULT 'running',
        exit_code    INTEGER,
        detail       TEXT    NOT NULL DEFAULT '',
        FOREIGN KEY (schedule_id) REFERENCES schedules (id) ON DELETE CASCADE
    );
    CREATE INDEX IF NOT EXISTS idx_runs_schedule
        ON schedule_runs (schedule_id, started_at DESC);

    CREATE TABLE IF NOT EXISTS restart_policies (
        project       TEXT PRIMARY KEY,
        mode          TEXT    NOT NULL DEFAULT 'never',  -- never|always|on_failure
        delay_seconds REAL    NOT NULL DEFAULT 3.0,
        max_attempts  INTEGER NOT NULL DEFAULT 5,
        window_seconds REAL   NOT NULL DEFAULT 600.0,
        updated_at    REAL    NOT NULL
    );

    CREATE TABLE IF NOT EXISTS restart_attempts (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        project      TEXT    NOT NULL,
        attempted_at REAL    NOT NULL,
        exit_code    INTEGER,
        outcome      TEXT    NOT NULL DEFAULT '',
        detail       TEXT    NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_attempts_project
        ON restart_attempts (project, attempted_at DESC);

    CREATE TABLE IF NOT EXISTS alerts (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        project     TEXT    NOT NULL DEFAULT '',
        kind        TEXT    NOT NULL,
        severity    TEXT    NOT NULL DEFAULT 'warn',
        message     TEXT    NOT NULL,
        dedupe_key  TEXT    NOT NULL,
        created_at  REAL    NOT NULL,
        resolved_at REAL,
        resolved_by TEXT    NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_open
        ON alerts (resolved_at, created_at DESC);
    CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_dedupe
        ON alerts (dedupe_key) WHERE resolved_at IS NULL;
    """),
]


def _current_version(c: sqlite3.Connection) -> int:
    c.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
    row = c.execute("SELECT version FROM schema_version").fetchone()
    if row is None:
        c.execute("INSERT INTO schema_version (version) VALUES (0)")
        return 0
    return int(row["version"])


def migrate() -> int:
    """Apply pending migrations. Returns the version now in force."""
    global _initialised
    with _init_lock:
        c = conn()
        version = _current_version(c)
        for target, sql in _MIGRATIONS:
            if target <= version:
                continue
            # one transaction per migration: a failure leaves the old version
            c.execute("BEGIN IMMEDIATE")
            try:
                for statement in _split(sql):
                    c.execute(statement)
                c.execute("UPDATE schema_version SET version = ?", (target,))
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise
            version = target
        _initialised = True
        return version


def _split(sql: str) -> list[str]:
    """Split a migration into statements, keeping triggers intact.

    These migrations contain no triggers, so splitting on ';' is safe; the
    guard exists so a future trigger is not silently cut in half. It looks for
    CREATE TRIGGER specifically, because a plain column may legitimately be
    named "trigger".
    """
    if "CREATE TRIGGER" in sql.upper():
        raise RuntimeError("migration contains a trigger; split it by hand")
    return [s.strip() for s in sql.split(";") if s.strip()]


def ready() -> bool:
    return _initialised


def reset_for_tests() -> None:
    """Drop the per-thread connection so a test can point at a new file."""
    global _initialised, _db_path
    close_thread_connection()
    with _init_lock:
        _initialised = False
        _db_path = None
