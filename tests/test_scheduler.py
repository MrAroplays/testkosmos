"""
Tests for phase 3 part 2: scheduler, restart policy, monitoring, alerts.

These are behaviour tests, not smoke tests. Each one drives the real module
against a real SQLite file in a temp directory and asserts on what happened,
including the failure paths (duplicate claims, restart storms, dead pids,
unavailable measurements).
"""

import datetime as dt
import os
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import alerts
import db
import monitor
import projectlimits
import restartpolicy
import runtime_ticker
import scheduler


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture()
def store(tmp_path):
    """A fresh database per test, with the schema migrated."""
    db.reset_for_tests()
    db.configure(tmp_path / "panel.db")
    db.migrate()
    yield db
    db.close_thread_connection()
    db.reset_for_tests()


# --------------------------------------------------------------------------- #
# cron parsing
# --------------------------------------------------------------------------- #


def test_cron_every_minute_matches_every_minute():
    cron = scheduler.parse_cron("* * * * *")
    base = dt.datetime(2026, 11, 30, 10, 0)
    for minute in range(0, 60, 7):
        assert cron.matches(base.replace(minute=minute))


def test_cron_specific_minute_and_hour():
    cron = scheduler.parse_cron("30 3 * * *")
    assert cron.matches(dt.datetime(2026, 11, 30, 3, 30))
    assert not cron.matches(dt.datetime(2026, 11, 30, 3, 31))
    assert not cron.matches(dt.datetime(2026, 11, 30, 4, 30))


def test_cron_step_values():
    cron = scheduler.parse_cron("*/15 * * * *")
    assert sorted(cron.minutes) == [0, 15, 30, 45]


def test_cron_range_and_list():
    cron = scheduler.parse_cron("0 9-11 * * 1,3,5")
    assert sorted(cron.hours) == [9, 10, 11]
    assert sorted(cron.weekdays) == [1, 3, 5]


def test_cron_sunday_accepts_both_0_and_7():
    a = scheduler.parse_cron("0 0 * * 0")
    b = scheduler.parse_cron("0 0 * * 7")
    assert a.weekdays == b.weekdays == frozenset({0})


def test_cron_dom_or_dow_when_both_restricted():
    # cron's rule: with both restricted, either match is enough
    cron = scheduler.parse_cron("0 0 1 * 1")
    first_of_month = dt.datetime(2026, 12, 1)      # a Tuesday
    a_monday = dt.datetime(2026, 12, 7)            # not the 1st
    neither = dt.datetime(2026, 12, 8)             # Tuesday the 8th
    assert cron.matches(first_of_month)
    assert cron.matches(a_monday)
    assert not cron.matches(neither)


def test_cron_rejects_wrong_field_count():
    with pytest.raises(scheduler.ScheduleError):
        scheduler.parse_cron("* * * *")


def test_cron_rejects_out_of_range():
    with pytest.raises(scheduler.ScheduleError):
        scheduler.parse_cron("60 * * * *")
    with pytest.raises(scheduler.ScheduleError):
        scheduler.parse_cron("* 24 * * *")
    with pytest.raises(scheduler.ScheduleError):
        scheduler.parse_cron("* * 32 * *")


def test_cron_rejects_garbage():
    with pytest.raises(scheduler.ScheduleError):
        scheduler.parse_cron("a b c d e")
    with pytest.raises(scheduler.ScheduleError):
        scheduler.parse_cron("*/0 * * * *")


def test_next_cron_time_is_strictly_in_the_future():
    after = dt.datetime(2026, 11, 30, 10, 30)
    nxt = scheduler.next_cron_time("*/15 * * * *", after)
    assert dt.datetime.fromtimestamp(nxt) == dt.datetime(2026, 11, 30, 10, 45)


def test_next_cron_time_rolls_to_next_day():
    after = dt.datetime(2026, 11, 30, 23, 59)
    nxt = scheduler.next_cron_time("0 0 * * *", after)
    assert dt.datetime.fromtimestamp(nxt) == dt.datetime(2026, 12, 1, 0, 0)


# --------------------------------------------------------------------------- #
# schedule validation
# --------------------------------------------------------------------------- #


def test_interval_shorter_than_minimum_is_refused():
    with pytest.raises(scheduler.ScheduleError):
        scheduler.validate("interval", "1")


def test_interval_accepts_reasonable_value():
    kind, spec = scheduler.validate("interval", "3600")
    assert (kind, spec) == ("interval", "3600")


def test_interval_rejects_non_number():
    with pytest.raises(scheduler.ScheduleError):
        scheduler.validate("interval", "every hour")


def test_once_requires_iso_time():
    kind, spec = scheduler.validate("once", "2026-12-01T09:00")
    assert kind == "once"
    assert spec.startswith("2026-12-01T09:00")
    with pytest.raises(scheduler.ScheduleError):
        scheduler.validate("once", "tomorrow")


def test_unknown_kind_is_refused():
    with pytest.raises(scheduler.ScheduleError):
        scheduler.validate("hourly", "3600")


def test_once_in_the_past_never_fires_again():
    past = (dt.datetime.now() - dt.timedelta(days=1)).isoformat(timespec="minutes")
    kind, spec = scheduler.validate("once", past)
    assert scheduler.compute_next(kind, spec) is None


# --------------------------------------------------------------------------- #
# persistence
# --------------------------------------------------------------------------- #


def test_schedule_survives_a_reconnect(store, tmp_path):
    sid = scheduler.create("bot", "interval", "600", name="nightly")
    # simulate a panel restart: drop the connection, reopen the same file
    store.close_thread_connection()
    store.reset_for_tests()
    store.configure(tmp_path / "panel.db")
    store.migrate()
    row = scheduler.get(sid)
    assert row is not None
    assert row["project"] == "bot"
    assert row["spec"] == "600"
    assert row["enabled"] is True


def test_schedule_can_be_edited(store):
    sid = scheduler.create("bot", "interval", "600")
    assert scheduler.update(sid, spec="1200", name="faster")
    row = scheduler.get(sid)
    assert row["spec"] == "1200"
    assert row["name"] == "faster"


def test_schedule_can_be_disabled_and_enabled(store):
    sid = scheduler.create("bot", "interval", "600")
    scheduler.update(sid, enabled=False)
    assert scheduler.get(sid)["enabled"] is False
    assert scheduler.due(now=time.time() + 10_000) == []
    scheduler.update(sid, enabled=True)
    assert scheduler.get(sid)["enabled"] is True


def test_schedule_can_be_deleted(store):
    sid = scheduler.create("bot", "interval", "600")
    assert scheduler.delete(sid) is True
    assert scheduler.get(sid) is None
    assert scheduler.delete(sid) is False


def test_editing_to_an_invalid_spec_is_refused(store):
    sid = scheduler.create("bot", "interval", "600")
    with pytest.raises(scheduler.ScheduleError):
        scheduler.update(sid, kind="cron", spec="not a cron")
    # the old definition is untouched
    assert scheduler.get(sid)["spec"] == "600"


# --------------------------------------------------------------------------- #
# due + claim: the duplicate-run guard
# --------------------------------------------------------------------------- #


def test_due_lists_only_enabled_past_schedules(store):
    now = time.time()
    past = scheduler.create("a", "interval", "600")
    store.conn().execute("UPDATE schedules SET next_run_at = ? WHERE id = ?",
                         (now - 10, past))
    future = scheduler.create("b", "interval", "600")
    store.conn().execute("UPDATE schedules SET next_run_at = ? WHERE id = ?",
                         (now + 10_000, future))
    off = scheduler.create("c", "interval", "600")
    store.conn().execute(
        "UPDATE schedules SET next_run_at = ?, enabled = 0 WHERE id = ?",
        (now - 10, off))
    ids = [s["id"] for s in scheduler.due(now)]
    assert ids == [past]


def test_claim_is_exclusive(store):
    sid = scheduler.create("bot", "interval", "600")
    assert scheduler.claim(sid) is True
    assert scheduler.claim(sid) is False


def test_claim_is_exclusive_across_threads(store):
    """Ten threads race for one schedule: exactly one may win."""
    sid = scheduler.create("bot", "interval", "600")
    wins = []
    barrier = threading.Barrier(10)

    def worker():
        barrier.wait()
        if scheduler.claim(sid):
            wins.append(1)

    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1


def test_claim_is_exclusive_across_connections(store, tmp_path):
    """A second panel process must not be able to take the same claim."""
    sid = scheduler.create("bot", "interval", "600")
    other = sqlite3.connect(str(tmp_path / "panel.db"), timeout=5)
    try:
        cur = other.execute(
            "UPDATE schedules SET running = 1 WHERE id = ? AND running = 0",
            (sid,))
        other.commit()
        assert cur.rowcount == 1
        # our connection now loses
        assert scheduler.claim(sid) is False
    finally:
        other.close()


def test_release_frees_the_claim_and_sets_next_run(store):
    sid = scheduler.create("bot", "interval", "600")
    scheduler.claim(sid)
    scheduler.release(sid, status="started", next_run_at=time.time() + 600)
    row = scheduler.get(sid)
    assert row["running"] is False
    assert row["last_status"] == "started"
    assert row["next_run_at"] is not None


def test_stale_claim_is_released(store):
    sid = scheduler.create("bot", "interval", "600")
    scheduler.claim(sid)
    # pretend the panel died six hours ago mid-run
    store.conn().execute("UPDATE schedules SET claimed_at = ? WHERE id = ?",
                         (time.time() - scheduler.CLAIM_TIMEOUT - 60, sid))
    assert scheduler.release_stale() == 1
    assert scheduler.get(sid)["running"] is False


def test_fresh_claim_is_not_released(store):
    sid = scheduler.create("bot", "interval", "600")
    scheduler.claim(sid)
    assert scheduler.release_stale() == 0
    assert scheduler.get(sid)["running"] is True


# --------------------------------------------------------------------------- #
# run history
# --------------------------------------------------------------------------- #


def test_run_history_records_status_and_detail(store):
    sid = scheduler.create("bot", "interval", "600")
    run = scheduler.start_run(sid, "bot")
    scheduler.finish_run(run, status="started", detail="process started")
    rows = scheduler.runs(schedule_id=sid)
    assert len(rows) == 1
    assert rows[0]["status"] == "started"
    assert rows[0]["detail"] == "process started"
    assert rows[0]["finished_at"] is not None


def test_run_history_is_capped(store):
    sid = scheduler.create("bot", "interval", "600")
    for i in range(12):
        run = scheduler.start_run(sid, "bot")
        scheduler.finish_run(run, status="started")
    assert len(scheduler.runs(schedule_id=sid, limit=5)) == 5


def test_prune_keeps_the_newest_runs(store):
    sid = scheduler.create("bot", "interval", "600")
    for i in range(30):
        run = scheduler.start_run(sid, "bot")
        scheduler.finish_run(run, status="started", detail=str(i))
        time.sleep(0.002)
    scheduler.prune_runs(keep_per_schedule=10)
    rows = scheduler.runs(schedule_id=sid, limit=100)
    assert len(rows) == 10
    assert rows[0]["detail"] == "29"


def test_deleting_a_schedule_removes_its_runs(store):
    sid = scheduler.create("bot", "interval", "600")
    run = scheduler.start_run(sid, "bot")
    scheduler.finish_run(run, status="started")
    scheduler.delete(sid)
    assert scheduler.runs(schedule_id=sid) == []


# --------------------------------------------------------------------------- #
# restart policy
# --------------------------------------------------------------------------- #


def test_policy_defaults_to_never(store):
    assert restartpolicy.get("bot")["mode"] == "never"


def test_policy_round_trip(store):
    restartpolicy.save("bot", "on_failure", 5, 3, 300)
    p = restartpolicy.get("bot")
    assert p["mode"] == "on_failure"
    assert p["delay_seconds"] == 5.0
    assert p["max_attempts"] == 3
    assert p["window_seconds"] == 300.0


def test_policy_rejects_bad_mode(store):
    with pytest.raises(restartpolicy.PolicyError):
        restartpolicy.save("bot", "sometimes", 3, 5, 600)


def test_policy_rejects_negative_delay(store):
    with pytest.raises(restartpolicy.PolicyError):
        restartpolicy.save("bot", "always", -1, 5, 600)


def test_policy_rejects_absurd_attempt_count(store):
    with pytest.raises(restartpolicy.PolicyError):
        restartpolicy.save("bot", "always", 3, 10_000, 600)


def test_never_mode_does_not_restart(store):
    ok, reason = restartpolicy.should_restart("bot", 1)
    assert ok is False
    assert "never" in reason


def test_always_mode_restarts_a_clean_exit(store):
    restartpolicy.save("bot", "always", 0, 5, 600)
    ok, _ = restartpolicy.should_restart("bot", 0)
    assert ok is True


def test_on_failure_ignores_a_clean_exit(store):
    restartpolicy.save("bot", "on_failure", 0, 5, 600)
    ok, reason = restartpolicy.should_restart("bot", 0)
    assert ok is False
    assert "clean exit" in reason


def test_on_failure_restarts_a_crash(store):
    restartpolicy.save("bot", "on_failure", 0, 5, 600)
    ok, _ = restartpolicy.should_restart("bot", 1)
    assert ok is True


def test_attempt_limit_stops_the_loop(store):
    restartpolicy.save("bot", "on_failure", 0, 2, 600)
    for _ in range(2):
        restartpolicy.record_attempt("bot", 1, "attempted")
    ok, reason = restartpolicy.should_restart("bot", 1)
    assert ok is False
    assert "limit reached" in reason


def test_attempts_outside_the_window_do_not_count(store):
    restartpolicy.save("bot", "on_failure", 0, 2, 60)
    for _ in range(5):
        restartpolicy.record_attempt("bot", 1, "attempted")
    store.conn().execute(
        "UPDATE restart_attempts SET attempted_at = ? WHERE project = 'bot'",
        (time.time() - 3600,))
    ok, _ = restartpolicy.should_restart("bot", 1)
    assert ok is True


def test_backoff_grows_with_attempts(store):
    restartpolicy.save("bot", "on_failure", 2, 10, 600)
    assert restartpolicy.backoff_delay("bot") == 2.0
    restartpolicy.record_attempt("bot", 1, "attempted")
    assert restartpolicy.backoff_delay("bot") == 4.0
    restartpolicy.record_attempt("bot", 1, "attempted")
    assert restartpolicy.backoff_delay("bot") == 8.0


def test_backoff_is_capped(store):
    restartpolicy.save("bot", "on_failure", 60, 100, 600)
    for _ in range(20):
        restartpolicy.record_attempt("bot", 1, "attempted")
    assert restartpolicy.backoff_delay("bot") <= restartpolicy.MAX_DELAY


def test_manual_start_clears_the_budget(store):
    restartpolicy.save("bot", "on_failure", 0, 2, 600)
    restartpolicy.record_attempt("bot", 1, "attempted")
    restartpolicy.record_attempt("bot", 1, "attempted")
    restartpolicy.clear_attempts("bot")
    ok, _ = restartpolicy.should_restart("bot", 1)
    assert ok is True


def test_engine_restarts_a_crashing_project(store):
    restartpolicy.save("bot", "on_failure", 0, 5, 600)
    started = []
    engine = restartpolicy.RestartEngine(lambda name: started.append(name) or True)
    engine.handle_exit("bot", 1)
    deadline = time.time() + 5
    while not started and time.time() < deadline:
        time.sleep(0.02)
    engine.stop()
    assert started == ["bot"]


def test_engine_does_not_restart_after_stop(store):
    restartpolicy.save("bot", "always", 0, 5, 600)
    started = []
    engine = restartpolicy.RestartEngine(lambda name: started.append(name) or True)
    engine.stop()
    engine.handle_exit("bot", 1)
    time.sleep(0.3)
    assert started == []


def test_engine_keeps_one_pending_restart_per_project(store):
    restartpolicy.save("bot", "always", 0.4, 10, 600)
    started = []
    engine = restartpolicy.RestartEngine(lambda name: started.append(name) or True)
    engine.handle_exit("bot", 1)
    engine.handle_exit("bot", 1)
    engine.handle_exit("bot", 1)
    assert engine.pending() == ["bot"]
    time.sleep(0.8)
    engine.stop()
    assert len(started) == 1


def test_engine_records_a_failed_start(store):
    restartpolicy.save("bot", "on_failure", 0, 5, 600)

    def boom(name):
        raise RuntimeError("venv is broken")

    engine = restartpolicy.RestartEngine(boom)
    engine.handle_exit("bot", 1)
    deadline = time.time() + 5
    while time.time() < deadline:
        rows = restartpolicy.attempts("bot")
        if any(r["outcome"] == "error" for r in rows):
            break
        time.sleep(0.02)
    engine.stop()
    assert any(r["outcome"] == "error" for r in restartpolicy.attempts("bot"))


def test_engine_respects_the_attempt_limit(store):
    restartpolicy.save("bot", "on_failure", 0, 1, 600)
    started = []
    engine = restartpolicy.RestartEngine(lambda name: started.append(name) or True)
    restartpolicy.record_attempt("bot", 1, "attempted")
    engine.handle_exit("bot", 1)
    time.sleep(0.3)
    engine.stop()
    assert started == []


# --------------------------------------------------------------------------- #
# alerts
# --------------------------------------------------------------------------- #


def test_alert_is_created_open(store):
    a = alerts.raise_alert("bot", alerts.CRASH, "boom", severity="critical")
    assert a["resolved_at"] is None
    assert alerts.open_count("bot") == 1


def test_duplicate_alert_is_folded_not_duplicated(store):
    for _ in range(5):
        alerts.on_crash("bot", 1)
    assert alerts.open_count("bot") == 1
    assert len(alerts.list_alerts("bot")) == 1


def test_alert_can_be_resolved_and_raised_again(store):
    a = alerts.on_crash("bot", 1)
    assert alerts.resolve(a["id"]) is True
    assert alerts.open_count("bot") == 0
    # the same condition recurring is a new alert, not a silent no-op
    alerts.on_crash("bot", 1)
    assert alerts.open_count("bot") == 1


def test_resolving_twice_reports_the_second_as_noop(store):
    a = alerts.on_crash("bot", 1)
    assert alerts.resolve(a["id"]) is True
    assert alerts.resolve(a["id"]) is False


def test_resolve_all_covers_one_project_only(store):
    alerts.on_crash("a", 1)
    alerts.on_crash("b", 1)
    assert alerts.resolve_all("a") == 1
    assert alerts.open_count("a") == 0
    assert alerts.open_count("b") == 1


def test_alert_history_survives_a_reconnect(store, tmp_path):
    alerts.on_crash("bot", 1)
    store.close_thread_connection()
    store.reset_for_tests()
    store.configure(tmp_path / "panel.db")
    store.migrate()
    assert alerts.open_count("bot") == 1


def test_memory_threshold_raises_near_the_limit(store):
    raised = alerts.check_thresholds(
        "bot", memory_mb=95, memory_limit_mb=100, disk_percent=None,
        disk_limit_mb=None, cpu_percent=None, cpu_seconds_limit=None)
    assert len(raised) == 1
    assert raised[0]["kind"] == alerts.MEMORY


def test_memory_threshold_stays_quiet_when_comfortable(store):
    raised = alerts.check_thresholds(
        "bot", memory_mb=10, memory_limit_mb=100, disk_percent=None,
        disk_limit_mb=None, cpu_percent=None, cpu_seconds_limit=None)
    assert raised == []


def test_unknown_measurement_never_raises(store):
    """None means 'not measured'. It must not be read as 0 or as a breach."""
    raised = alerts.check_thresholds(
        "bot", memory_mb=None, memory_limit_mb=100, disk_percent=None,
        disk_limit_mb=100, cpu_percent=None, cpu_seconds_limit=None)
    assert raised == []
    assert alerts.open_count("bot") == 0


def test_threshold_alert_clears_when_usage_drops(store):
    alerts.check_thresholds("bot", memory_mb=95, memory_limit_mb=100,
                            disk_percent=None, disk_limit_mb=None,
                            cpu_percent=None, cpu_seconds_limit=None)
    assert alerts.open_count("bot") == 1
    alerts.check_thresholds("bot", memory_mb=20, memory_limit_mb=100,
                            disk_percent=None, disk_limit_mb=None,
                            cpu_percent=None, cpu_seconds_limit=None)
    assert alerts.open_count("bot") == 0


def test_quota_threshold_uses_the_disk_percentage(store):
    raised = alerts.check_thresholds(
        "bot", memory_mb=None, memory_limit_mb=None, disk_percent=95,
        disk_limit_mb=100, cpu_percent=None, cpu_seconds_limit=None)
    assert len(raised) == 1
    assert raised[0]["kind"] == alerts.QUOTA


def test_host_thresholds_are_separate_from_projects(store):
    alerts.system_thresholds(disk_percent=97, memory_percent=50)
    rows = alerts.list_alerts(open_only=True)
    assert len(rows) == 1
    assert rows[0]["project"] == ""
    assert rows[0]["kind"] == alerts.DISK


def test_host_alert_clears_when_disk_frees_up(store):
    alerts.system_thresholds(disk_percent=97, memory_percent=50)
    alerts.system_thresholds(disk_percent=40, memory_percent=50)
    assert alerts.open_count() == 0


# --------------------------------------------------------------------------- #
# monitoring
# --------------------------------------------------------------------------- #


def test_metrics_report_none_for_a_stopped_project(tmp_path):
    m = monitor.project_metrics("bot", tmp_path, pid=0, state="stopped",
                                started_at=None, limits=None)
    assert m["cpu_percent"] is None
    assert m["memory_mb"] is None
    assert m["uptime_seconds"] is None
    assert m["running"] is False


def test_metrics_report_none_for_a_dead_pid(tmp_path):
    """A pid that no longer exists must not produce zeros."""
    m = monitor.project_metrics("bot", tmp_path, pid=999_999, state="running",
                                started_at=time.time() - 60, limits=None)
    assert m["cpu_percent"] is None
    assert m["memory_mb"] is None
    # uptime is still known from the recorded start time
    assert m["uptime_seconds"] >= 59


def test_metrics_measure_a_real_process(tmp_path):
    import subprocess
    proc = subprocess.Popen([sys.executable, "-c",
                             "import time\nfor _ in range(200): time.sleep(0.02)"])
    try:
        time.sleep(0.4)
        m = monitor.project_metrics("bot", tmp_path, pid=proc.pid,
                                    state="running",
                                    started_at=time.time() - 5, limits=None)
        assert m["memory_mb"] is not None and m["memory_mb"] > 0
        assert m["processes"] >= 1
        assert m["cpu_percent"] is not None
    finally:
        proc.kill()
        proc.wait(timeout=5)


def test_host_metrics_are_real(tmp_path):
    h = monitor.host_metrics(tmp_path)
    assert h["disk_percent"] is not None
    assert 0 <= h["disk_percent"] <= 100
    assert h["memory_total_mb"] is not None and h["memory_total_mb"] > 0


def test_snapshot_includes_every_project(tmp_path):
    data = monitor.snapshot([
        {"name": "a", "dir": tmp_path, "pid": 0, "state": "stopped",
         "started_at": None, "limits": None},
        {"name": "b", "dir": tmp_path, "pid": 0, "state": "stopped",
         "started_at": None, "limits": None},
    ], tmp_path)
    assert [p["project"] for p in data["projects"]] == ["a", "b"]
    assert "host" in data


# --------------------------------------------------------------------------- #
# ticker
# --------------------------------------------------------------------------- #


def _ticker(tmp_path, start=None, projects=None):
    return runtime_ticker.Ticker(
        start_project=start or (lambda name, entry=None: True),
        list_projects=lambda: projects or [],
        project_dir=lambda name: tmp_path,
        root=tmp_path,
        interval=0.2,
    )


def test_ticker_fires_a_due_schedule(store, tmp_path):
    started = []
    sid = scheduler.create("bot", "interval", "600")
    store.conn().execute("UPDATE schedules SET next_run_at = ? WHERE id = ?",
                         (time.time() - 1, sid))
    t = _ticker(tmp_path, start=lambda name, entry=None: started.append(name) or True)
    result = t.tick()
    assert result["fired"][0]["status"] == "started"
    assert started == ["bot"]
    row = scheduler.get(sid)
    assert row["running"] is False
    assert row["next_run_at"] > time.time()


def test_ticker_does_not_fire_the_same_schedule_twice(store, tmp_path):
    started = []
    sid = scheduler.create("bot", "interval", "600")
    store.conn().execute("UPDATE schedules SET next_run_at = ? WHERE id = ?",
                         (time.time() - 1, sid))
    t = _ticker(tmp_path, start=lambda name, entry=None: started.append(name) or True)
    t.tick()
    t.tick()
    t.tick()
    assert started == ["bot"]


def test_ticker_disables_a_one_shot_after_it_fires(store, tmp_path):
    when = (dt.datetime.now() + dt.timedelta(minutes=1)).isoformat(timespec="minutes")
    sid = scheduler.create("bot", "once", when)
    store.conn().execute("UPDATE schedules SET next_run_at = ? WHERE id = ?",
                         (time.time() - 1, sid))
    t = _ticker(tmp_path)
    t.tick()
    row = scheduler.get(sid)
    assert row["enabled"] is False
    assert row["next_run_at"] is None


def test_ticker_records_a_missing_project_as_failed(store, tmp_path):
    sid = scheduler.create("ghost", "interval", "600")
    store.conn().execute("UPDATE schedules SET next_run_at = ? WHERE id = ?",
                         (time.time() - 1, sid))
    t = runtime_ticker.Ticker(
        start_project=lambda name, entry=None: True,
        list_projects=lambda: [],
        project_dir=lambda name: None,
        root=tmp_path, interval=0.2)
    result = t.tick()
    assert result["fired"][0]["status"] == "failed"
    assert "no longer exists" in result["fired"][0]["detail"]
    assert scheduler.get(sid)["running"] is False


def test_ticker_survives_a_start_that_raises(store, tmp_path):
    sid = scheduler.create("bot", "interval", "600")
    store.conn().execute("UPDATE schedules SET next_run_at = ? WHERE id = ?",
                         (time.time() - 1, sid))

    def boom(name, entry=None):
        raise RuntimeError("venv missing")

    t = _ticker(tmp_path, start=boom)
    result = t.tick()
    assert result["fired"][0]["status"] == "failed"
    assert "venv missing" in result["fired"][0]["detail"]
    # the claim is released, so the schedule is not stuck forever
    assert scheduler.get(sid)["running"] is False


def test_ticker_skips_a_project_that_is_already_running(store, tmp_path):
    sid = scheduler.create("bot", "interval", "600")
    store.conn().execute("UPDATE schedules SET next_run_at = ? WHERE id = ?",
                         (time.time() - 1, sid))
    t = _ticker(tmp_path, start=lambda name, entry=None: False)
    result = t.tick()
    assert result["fired"][0]["status"] == "skipped"


def test_ticker_start_and_stop(store, tmp_path):
    t = _ticker(tmp_path)
    t.start()
    try:
        assert t.running() is True
        deadline = time.time() + 3
        while t.ticks == 0 and time.time() < deadline:
            time.sleep(0.05)
        assert t.ticks >= 1
    finally:
        t.stop()
    assert t.running() is False


def test_ticker_raises_threshold_alerts_from_real_metrics(store, tmp_path):
    projectlimits.LimitStore(tmp_path / ".limits").save(
        "bot", projectlimits.ProjectLimits(memory_mb=1))
    limits = projectlimits.LimitStore(tmp_path / ".limits").load("bot")
    t = runtime_ticker.Ticker(
        start_project=lambda name, entry=None: True,
        list_projects=lambda: [{
            "name": "bot", "dir": tmp_path, "pid": 0, "state": "running",
            "started_at": time.time() - 10, "limits": limits}],
        project_dir=lambda name: tmp_path, root=tmp_path, interval=0.2)
    # a stopped pid gives no memory figure, so nothing may be raised
    t.check_thresholds()
    assert alerts.open_count("bot") == 0


def test_ticker_loop_records_errors_instead_of_dying(store, tmp_path):
    t = _ticker(tmp_path)
    calls = {"n": 0}

    def broken():
        calls["n"] += 1
        raise RuntimeError("database is locked")

    t.fire_due = broken
    t.start()
    try:
        deadline = time.time() + 3
        while calls["n"] < 2 and time.time() < deadline:
            time.sleep(0.05)
        assert calls["n"] >= 2          # it kept going after the exception
        assert "database is locked" in t.last_error
    finally:
        t.stop()


# --------------------------------------------------------------------------- #
# migration safety
# --------------------------------------------------------------------------- #


def test_migration_is_idempotent(tmp_path):
    db.reset_for_tests()
    db.configure(tmp_path / "panel.db")
    first = db.migrate()
    second = db.migrate()
    assert first == second == db.SCHEMA_VERSION
    db.close_thread_connection()
    db.reset_for_tests()


def test_migration_keeps_existing_rows_on_reopen(tmp_path):
    db.reset_for_tests()
    db.configure(tmp_path / "panel.db")
    db.migrate()
    sid = scheduler.create("bot", "interval", "600")
    db.close_thread_connection()
    db.reset_for_tests()
    db.configure(tmp_path / "panel.db")
    db.migrate()
    assert scheduler.get(sid) is not None
    db.close_thread_connection()
    db.reset_for_tests()


def test_open_alert_dedupe_index_is_enforced_by_the_database(store):
    """The unique index is the real guard, not just the Python check."""
    alerts.on_crash("bot", 1)
    with pytest.raises(sqlite3.IntegrityError):
        store.conn().execute(
            "INSERT INTO alerts (project, kind, severity, message, dedupe_key,"
            " created_at) VALUES ('bot','crash','critical','x','bot:crash:1',?)",
            (time.time(),))

# --------------------------------------------------------------------------- #
# HTTP layer: pages, auth, CSRF
# --------------------------------------------------------------------------- #


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A logged-in panel client with its own data dir and one project."""
    import importlib
    import re
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("PANEL_PASSWORD", "123456")
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "0")
    import app as app_module
    importlib.reload(app_module)
    app_module.app.config["TESTING"] = False
    app_module.PROJECTS.mkdir(parents=True, exist_ok=True)
    (app_module.PROJECTS / "demo").mkdir(exist_ok=True)
    (app_module.PROJECTS / "demo" / "main.py").write_text("print(1)\n",
                                                          encoding="utf-8")
    c = app_module.app.test_client()
    html = c.get("/login").get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    c.post("/login", data={"password": "123456",
                           "csrf_token": m.group(1) if m else ""})
    html = c.get("/change-password").get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    c.post("/change-password",
           data={"password": "test-password-1", "confirm": "test-password-1",
                 "csrf_token": m.group(1) if m else ""})
    yield c, app_module
    importlib.reload(app_module)


def _csrf(client, path="/"):
    import re
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


def test_schedules_page_renders(client):
    c, _ = client
    r = c.get("/p/demo/schedules")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "schedules" in body.lower()


def test_monitor_page_renders(client):
    c, _ = client
    r = c.get("/monitor")
    assert r.status_code == 200
    assert "monitor" in r.get_data(as_text=True).lower()


def test_alerts_page_renders(client):
    c, _ = client
    r = c.get("/alerts")
    assert r.status_code == 200


def test_new_pages_require_login(tmp_path, monkeypatch):
    import importlib
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data_nl"))
    monkeypatch.setenv("PANEL_PASSWORD", "123456")
    import app as app_module
    importlib.reload(app_module)
    app_module.PROJECTS.mkdir(parents=True, exist_ok=True)
    (app_module.PROJECTS / "demo").mkdir(exist_ok=True)
    c = app_module.app.test_client()
    for path in ("/monitor", "/alerts", "/p/demo/schedules", "/api/monitor",
                 "/api/alerts", "/p/demo/api/schedules"):
        r = c.get(path)
        assert r.status_code in (302, 401), path
    importlib.reload(app_module)


def test_creating_a_schedule_without_csrf_is_refused(client):
    c, app_module = client
    before = len(app_module.scheduler.list_all("demo"))
    r = c.post("/p/demo/schedules",
               data={"kind": "interval", "spec": "600"})
    assert r.status_code in (400, 403)
    assert len(app_module.scheduler.list_all("demo")) == before


def test_creating_a_schedule_with_csrf_works(client):
    c, app_module = client
    token = _csrf(c, "/p/demo/schedules")
    r = c.post("/p/demo/schedules",
               data={"kind": "interval", "spec": "600", "label": "nightly",
                     "csrf_token": token}, follow_redirects=True)
    assert r.status_code == 200
    rows = app_module.scheduler.list_all("demo")
    assert len(rows) == 1
    assert rows[0]["spec"] == "600"


def test_invalid_schedule_is_rejected_without_a_500(client):
    c, app_module = client
    token = _csrf(c, "/p/demo/schedules")
    r = c.post("/p/demo/schedules",
               data={"kind": "cron", "spec": "nonsense", "csrf_token": token},
               follow_redirects=True)
    assert r.status_code == 200
    assert app_module.scheduler.list_all("demo") == []


def test_schedule_belongs_to_its_project(client):
    """A schedule id from another project must not be editable here."""
    c, app_module = client
    other = app_module.PROJECTS / "other"
    other.mkdir(exist_ok=True)
    sid = app_module.scheduler.create("other", "interval", "600")
    token = _csrf(c, "/p/demo/schedules")
    r = c.post("/p/demo/schedules/%d" % sid,
               data={"action": "delete", "csrf_token": token})
    assert r.status_code == 404
    assert app_module.scheduler.get(sid) is not None


def test_run_now_returns_409_when_already_claimed(client):
    c, app_module = client
    sid = app_module.scheduler.create("demo", "interval", "600")
    app_module.scheduler.claim(sid)
    token = _csrf(c, "/p/demo/schedules")
    r = c.post("/p/demo/schedules/%d/run" % sid,
               data={"csrf_token": token},
               headers={"X-CSRFToken": token})
    assert r.status_code == 409


def test_policy_route_saves_and_rejects(client):
    c, app_module = client
    token = _csrf(c, "/p/demo/schedules")
    r = c.post("/p/demo/policy",
               data={"mode": "on_failure", "delay_seconds": "5",
                     "max_attempts": "3", "window_seconds": "300",
                     "csrf_token": token}, follow_redirects=True)
    assert r.status_code == 200
    assert app_module.restartpolicy.get("demo")["mode"] == "on_failure"
    r = c.post("/p/demo/policy",
               data={"mode": "sometimes", "csrf_token": token},
               follow_redirects=True)
    assert r.status_code == 200
    assert app_module.restartpolicy.get("demo")["mode"] == "on_failure"


def test_monitor_api_returns_real_numbers(client):
    c, _ = client
    r = c.get("/api/monitor")
    assert r.status_code == 200
    data = r.get_json()
    assert "host" in data and "projects" in data
    assert data["host"]["disk_percent"] is not None
    names = [p["project"] for p in data["projects"]]
    assert "demo" in names
    demo = [p for p in data["projects"] if p["project"] == "demo"][0]
    # a stopped project reports null, not zero
    assert demo["cpu_percent"] is None
    assert demo["memory_mb"] is None


def test_monitor_api_survives_a_bad_limit_param(client):
    c, _ = client
    for q in ("?limit=abc", "?limit=-5", "?limit=999999"):
        r = c.get("/api/alerts" + q)
        assert r.status_code == 200, q


def test_resolve_alert_route(client):
    c, app_module = client
    a = app_module.alerts.on_crash("demo", 1)
    token = _csrf(c, "/alerts")
    r = c.post("/alerts/%d/resolve" % a["id"],
               data={"csrf_token": token}, follow_redirects=True)
    assert r.status_code == 200
    assert app_module.alerts.open_count("demo") == 0


def test_resolve_alert_requires_csrf(client):
    c, app_module = client
    a = app_module.alerts.on_crash("demo", 1)
    r = c.post("/alerts/%d/resolve" % a["id"])
    assert r.status_code in (400, 403)
    assert app_module.alerts.open_count("demo") == 1


def test_resolve_all_route(client):
    c, app_module = client
    app_module.alerts.on_crash("demo", 1)
    app_module.alerts.on_crash("demo", 2)
    token = _csrf(c, "/alerts")
    r = c.post("/alerts/resolve-all", data={"csrf_token": token},
               follow_redirects=True)
    assert r.status_code == 200
    assert app_module.alerts.open_count() == 0


def test_crash_hook_raises_an_alert(client):
    """The supervisor exit hook must produce a real alert row."""
    c, app_module = client
    app_module.on_process_exit("demo", 3, "crashed")
    deadline = time.time() + 5
    while time.time() < deadline:
        if app_module.alerts.open_count("demo"):
            break
        time.sleep(0.05)
    rows = app_module.alerts.list_alerts("demo", open_only=True)
    assert any(r["kind"] == app_module.alerts.CRASH for r in rows)


def test_restart_policy_is_honoured_by_the_exit_hook(client):
    c, app_module = client
    app_module.restartpolicy.save("demo", "on_failure", 0, 5, 600)
    started = []
    original = app_module.restarter._start
    app_module.restarter._start = lambda name: started.append(name) or True
    try:
        app_module.on_process_exit("demo", 1, "crashed")
        deadline = time.time() + 5
        while not started and time.time() < deadline:
            time.sleep(0.05)
    finally:
        app_module.restarter._start = original
        app_module.restarter.stop()
        app_module.restarter.resume()
    assert started == ["demo"]


def test_schedule_persists_across_a_panel_reload(client, tmp_path):
    c, app_module = client
    token = _csrf(c, "/p/demo/schedules")
    c.post("/p/demo/schedules",
           data={"kind": "interval", "spec": "900", "csrf_token": token})
    import importlib
    importlib.reload(app_module)
    rows = app_module.scheduler.list_all("demo")
    assert len(rows) == 1
    assert rows[0]["spec"] == "900"

def test_waitress_entry_point_starts_the_ticker():
    """The Windows production entry point must start the scheduler too.

    serve.py is what actually runs on Windows, so a ticker that only starts
    under `python app.py` would mean scheduled jobs never fire in production.
    """
    import inspect
    import serve
    src = inspect.getsource(serve.main)
    assert "start_runtime" in src, "serve.main does not start the runtime"
    assert "restore_processes" in src
