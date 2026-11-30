"""
Core-stability tests for AroPyHost (phase 2).

These drive real subprocesses: the supervisor, the rotating log, the
launcher's rlimits and the crash-loop breaker are all exercised for real
rather than mocked.

Run:  .venv\\Scripts\\python.exe -m pytest tests -v
"""

import io
import os
import sys
import time
import zipfile
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

TEST_DATA = ROOT_DIR / "_pytest_data"
os.environ["DATA_DIR"] = str(TEST_DATA)
os.environ.setdefault("PANEL_PASSWORD", "123456")
os.environ["SESSION_COOKIE_SECURE"] = "0"

import app as app_module          # noqa: E402
import applog                     # noqa: E402
import supervisor as sup          # noqa: E402

IS_WINDOWS = os.name == "nt"


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(autouse=True)
def clean_runtime(tmp_path_factory):
    """No process or state file leaks between tests.

    The app's supervisor is pointed at a per-test state directory so a test
    can never read (or signal) a real runtime record.
    """
    import shutil
    scratch = tmp_path_factory.mktemp("runtime")
    original_store = app_module.supervisor.store
    app_module.supervisor.store = sup.StateStore(scratch)
    app_module.PASSWORD_FILE.unlink(missing_ok=True)
    app_module.login_throttle.reset()
    yield
    try:
        app_module.supervisor.shutdown(timeout=3)
    except Exception:
        pass
    app_module.supervisor.store = original_store
    app_module.PASSWORD_FILE.unlink(missing_ok=True)
    shutil.rmtree(scratch, ignore_errors=True)


@pytest.fixture()
def project(tmp_path):
    """A real project directory under the app's PROJECTS root."""
    import shutil
    name = "stab%d" % (int(time.time() * 1000) % 100000)
    p = app_module.PROJECTS / name
    if p.exists():
        shutil.rmtree(p, ignore_errors=True)
    app_module.project_path(name)
    yield name, p
    try:
        app_module.supervisor.stop(name, timeout=3)
    except Exception:
        pass
    shutil.rmtree(p, ignore_errors=True)


def write_script(p: Path, filename: str, body: str) -> Path:
    f = p / filename
    f.write_text(body, encoding="utf-8")
    return f


def wait_until(predicate, timeout=15.0, interval=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


# --------------------------------------------------------------------------- #
# rotating log
# --------------------------------------------------------------------------- #


def test_log_rotates_at_ceiling(tmp_path):
    log = applog.RotatingLog(tmp_path / "console.log", max_bytes=1024, backups=2)
    for _ in range(20):
        log.append("x" * 200 + "\n")
    assert log.size() <= 1024
    assert (tmp_path / "console.log.1").exists()
    # never more than `backups` generations
    assert not (tmp_path / "console.log.3").exists()


def test_log_keeps_newest_generation(tmp_path):
    log = applog.RotatingLog(tmp_path / "console.log", max_bytes=512, backups=2)
    log.append("FIRST\n")
    for _ in range(10):
        log.append("y" * 200 + "\n")
    log.append("LAST\n")
    assert "LAST" in log.read_tail(4096)


def test_log_clear_removes_generations(tmp_path):
    log = applog.RotatingLog(tmp_path / "console.log", max_bytes=256, backups=2)
    for _ in range(10):
        log.append("z" * 100 + "\n")
    log.clear()
    assert log.size() == 0
    assert not (tmp_path / "console.log.1").exists()


def test_log_read_tail_is_bounded(tmp_path):
    log = applog.RotatingLog(tmp_path / "console.log", max_bytes=1024 * 1024)
    log.append("a" * 5000)
    assert len(log.read_tail(100)) == 100


def test_log_never_exceeds_ceiling_under_heavy_writes(tmp_path):
    """The real requirement: the file cannot grow without bound."""
    log = applog.RotatingLog(tmp_path / "console.log", max_bytes=8 * 1024, backups=3)
    for _ in range(500):
        log.append("line of console output %d\n" % _)
    total = sum(f.stat().st_size for f in tmp_path.glob("console.log*"))
    assert log.size() <= 8 * 1024
    assert total <= 8 * 1024 * 4 + 4096   # live + 3 generations, small slack


# --------------------------------------------------------------------------- #
# supervisor: start / stop / restart
# --------------------------------------------------------------------------- #


def test_start_and_stop_real_process(project):
    name, p = project
    write_script(p, "main.py", "import time\nwhile True:\n    time.sleep(0.2)\n")
    ok, reason = app_module.supervisor.start(
        name, [sys.executable, "-u", str(p / "main.py")],
        cwd=p, env=os.environ.copy(), entry="main.py")
    assert ok, reason
    assert wait_until(lambda: app_module.status(name) == "running")
    pid = app_module.supervisor.pid_of(name)
    assert pid and sup.pid_alive(pid)

    assert app_module.supervisor.stop(name, timeout=5)
    assert wait_until(lambda: not sup.pid_alive(pid))
    assert app_module.status(name) == "stopped"


def test_duplicate_start_is_refused(project):
    name, p = project
    write_script(p, "main.py", "import time\nwhile True:\n    time.sleep(0.2)\n")
    first, _ = app_module.supervisor.start(
        name, [sys.executable, "-u", str(p / "main.py")], cwd=p, env=os.environ.copy())
    assert first
    pid = app_module.supervisor.pid_of(name)

    second, reason = app_module.supervisor.start(
        name, [sys.executable, "-u", str(p / "main.py")], cwd=p, env=os.environ.copy())
    assert not second
    assert reason == "already_running"
    # still exactly one process
    assert app_module.supervisor.pid_of(name) == pid


def test_restart_replaces_process(project):
    name, p = project
    write_script(p, "main.py", "import time\nwhile True:\n    time.sleep(0.2)\n")
    app_module.supervisor.start(name, [sys.executable, "-u", str(p / "main.py")],
                                cwd=p, env=os.environ.copy())
    assert wait_until(lambda: app_module.status(name) == "running")
    old_pid = app_module.supervisor.pid_of(name)

    ok, reason = app_module.supervisor.restart(
        name, [sys.executable, "-u", str(p / "main.py")], cwd=p, env=os.environ.copy())
    assert ok, reason
    assert wait_until(lambda: app_module.status(name) == "running")
    new_pid = app_module.supervisor.pid_of(name)
    assert new_pid != old_pid
    assert not sup.pid_alive(old_pid)


def test_stop_kills_child_processes(project):
    """A project that spawns a child must not leave it running."""
    if IS_WINDOWS:
        pytest.skip("process-group semantics differ on Windows")
    name, p = project
    write_script(p, "main.py", (
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time\\nwhile True: time.sleep(0.2)'])\n"
        "print('child', child.pid, flush=True)\n"
        "while True:\n    time.sleep(0.2)\n"
    ))
    app_module.supervisor.start(name, [sys.executable, "-u", str(p / "main.py")],
                                cwd=p, env=os.environ.copy())
    assert wait_until(lambda: "child" in app_module.project_log(name).read_tail(2000))
    tail = app_module.project_log(name).read_tail(2000)
    child_pid = int([l for l in tail.splitlines() if l.startswith("child")][-1].split()[1])

    app_module.supervisor.stop(name, timeout=5)
    assert wait_until(lambda: not sup.pid_alive(child_pid), timeout=10)


def test_graceful_stop_lets_process_clean_up(project):
    """SIGTERM must be delivered before SIGKILL, so cleanup code can run."""
    if IS_WINDOWS:
        pytest.skip("SIGTERM semantics differ on Windows")
    name, p = project
    marker = p / "cleaned.txt"
    write_script(p, "main.py", (
        "import signal, time, pathlib\n"
        "def bye(sig, frm):\n"
        "    pathlib.Path('cleaned.txt').write_text('ok')\n"
        "    raise SystemExit(0)\n"
        "signal.signal(signal.SIGTERM, bye)\n"
        "while True:\n    time.sleep(0.1)\n"
    ))
    app_module.supervisor.start(name, [sys.executable, "-u", str(p / "main.py")],
                                cwd=p, env=os.environ.copy())
    assert wait_until(lambda: app_module.status(name) == "running")
    time.sleep(0.5)
    app_module.supervisor.stop(name, timeout=8)
    assert wait_until(lambda: marker.exists(), timeout=5), "cleanup handler never ran"


def test_crash_is_recorded(project):
    name, p = project
    write_script(p, "main.py", "raise SystemExit(3)\n")
    app_module.supervisor.start(name, [sys.executable, "-u", str(p / "main.py")],
                                cwd=p, env=os.environ.copy())
    assert wait_until(lambda: app_module.status(name) == "stopped", timeout=10)
    st = app_module.supervisor.state(name)
    assert st.last_exit == 3


def test_spawn_failure_is_reported(project):
    name, p = project
    ok, reason = app_module.supervisor.start(
        name, [str(p / "does-not-exist-binary")], cwd=p, env=os.environ.copy())
    assert not ok
    assert reason.startswith("spawn_failed")


# --------------------------------------------------------------------------- #
# crash-loop breaker
# --------------------------------------------------------------------------- #


def test_restart_backoff_grows_then_stops(tmp_path):
    s = sup.Supervisor(tmp_path / "rt1",
                       settings=sup.Settings(restart_backoff=2.0,
                                             restart_backoff_max=60.0,
                                             restart_window=300.0,
                                             restart_max_in_window=3))
    delays = []
    for _ in range(3):
        allowed, delay = s.allow_restart("p1")
        assert allowed
        delays.append(delay)
    assert delays == [2.0, 4.0, 8.0]
    allowed, _ = s.allow_restart("p1")
    assert not allowed, "breaker should have tripped"


def test_backoff_caps(tmp_path):
    s = sup.Supervisor(tmp_path / "rt2",
                       settings=sup.Settings(restart_backoff=10.0,
                                             restart_backoff_max=25.0,
                                             restart_window=300.0,
                                             restart_max_in_window=10))
    delays = [s.allow_restart("p2")[1] for _ in range(5)]
    assert delays == [10.0, 20.0, 25.0, 25.0, 25.0]


def test_breaker_forgets_old_crashes(tmp_path):
    """Crashes older than the window must not count against the project."""
    s = sup.Supervisor(tmp_path / "rt3",
                       settings=sup.Settings(restart_backoff=1.0,
                                             restart_backoff_max=4.0,
                                             restart_window=0.2,
                                             restart_max_in_window=2))
    assert s.allow_restart("p3")[0]
    assert s.allow_restart("p3")[0]
    assert not s.allow_restart("p3")[0]
    time.sleep(0.35)
    assert s.allow_restart("p3")[0], "window should have expired"


# --------------------------------------------------------------------------- #
# durable state and re-adoption
# --------------------------------------------------------------------------- #


def test_state_survives_a_new_supervisor(project):
    name, p = project
    write_script(p, "main.py", "import time\nwhile True:\n    time.sleep(0.2)\n")
    app_module.supervisor.start(name, [sys.executable, "-u", str(p / "main.py")],
                                cwd=p, env=os.environ.copy(), entry="main.py")
    assert wait_until(lambda: app_module.status(name) == "running")
    pid = app_module.supervisor.pid_of(name)

    # a brand-new supervisor over the same state dir, as if the panel had restarted
    fresh = sup.Supervisor(app_module.supervisor.store.root)
    st = fresh.store.load(name)
    assert st is not None and st.pid == pid and st.entry == "main.py"

    adopted = fresh.recover()
    assert name in adopted
    assert fresh.status(name) == "running"
    assert fresh.pid_of(name) == pid
    fresh.stop(name, timeout=5)


def test_recover_ignores_dead_pid(project):
    name, p = project
    store = app_module.supervisor.store
    st = sup.ProcState(name=name, pid=999999, state="running", entry="main.py")
    store.save(st)
    fresh = sup.Supervisor(store.root)
    adopted = fresh.recover()
    assert name not in adopted
    assert fresh.status(name) == "stopped"


def test_recover_ignores_reused_pid(project):
    """A recorded pid that now belongs to a different process must not be adopted."""
    name, p = project
    store = app_module.supervisor.store
    # our own pid is alive, but the recorded start time is wrong
    st = sup.ProcState(name=name, pid=os.getpid(), state="running",
                       entry="main.py", start_ticks=-1)
    store.save(st)
    fresh = sup.Supervisor(store.root)
    adopted = fresh.recover()
    assert name not in adopted
    assert fresh.status(name) == "stopped"


def test_stop_refuses_to_signal_a_reused_pid(project):
    """Stopping a stale record must not touch an unrelated live process."""
    name, p = project
    store = app_module.supervisor.store
    store.save(sup.ProcState(name=name, pid=os.getpid(), state="running",
                             entry="main.py", start_ticks=-1))
    fresh = sup.Supervisor(store.root)
    assert fresh.stop(name, timeout=1) is True
    assert sup.pid_alive(os.getpid()), "the unrelated process was signalled"


def test_pid_alive_helpers():
    assert sup.pid_alive(os.getpid())
    assert not sup.pid_alive(0)
    assert not sup.pid_alive(999999)


# --------------------------------------------------------------------------- #
# resource limits
# --------------------------------------------------------------------------- #


def test_launcher_parses_arguments():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "rl", ROOT_DIR / "runtime_launcher.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    opts, rest = mod._parse(["--mem-mb", "128", "--cpu-seconds", "30", "--", "/usr/bin/python", "-u", "x.py"])
    assert opts["mem_mb"] == 128
    assert opts["cpu_seconds"] == 30
    assert rest == ["/usr/bin/python", "-u", "x.py"]


@pytest.mark.skipif(IS_WINDOWS, reason="rlimits are POSIX only")
def test_launcher_enforces_memory_limit(tmp_path):
    """A process that allocates past its cap must be killed by the kernel."""
    script = tmp_path / "hog.py"
    script.write_text(
        "blocks = []\n"
        "for _ in range(400):\n"
        "    blocks.append(bytearray(4 * 1024 * 1024))\n"
        "print('survived')\n", encoding="utf-8")
    import subprocess
    r = subprocess.run(
        [sys.executable, str(ROOT_DIR / "runtime_launcher.py"),
         "--mem-mb", "64", "--", sys.executable, str(script)],
        capture_output=True, text=True, timeout=60)
    assert r.returncode != 0
    assert "survived" not in r.stdout


@pytest.mark.skipif(IS_WINDOWS, reason="rlimits are POSIX only")
def test_launcher_enforces_cpu_limit(tmp_path):
    script = tmp_path / "spin.py"
    script.write_text("while True:\n    pass\n", encoding="utf-8")
    import subprocess
    r = subprocess.run(
        [sys.executable, str(ROOT_DIR / "runtime_launcher.py"),
         "--cpu-seconds", "1", "--", sys.executable, str(script)],
        capture_output=True, text=True, timeout=60)
    assert r.returncode != 0


@pytest.mark.skipif(IS_WINDOWS, reason="rlimits are POSIX only")
def test_launcher_passes_through_when_unlimited(tmp_path):
    script = tmp_path / "ok.py"
    script.write_text("print('fine')\n", encoding="utf-8")
    import subprocess
    r = subprocess.run(
        [sys.executable, str(ROOT_DIR / "runtime_launcher.py"), "--", sys.executable, str(script)],
        capture_output=True, text=True, timeout=60)
    assert r.returncode == 0
    assert "fine" in r.stdout


def test_launcher_prefix_only_when_limits_set(monkeypatch):
    if IS_WINDOWS:
        assert app_module.launcher_prefix() is None
        return
    monkeypatch.setattr(app_module.supervisor, "limits", sup.Limits())
    assert app_module.launcher_prefix() is None
    monkeypatch.setattr(app_module.supervisor, "limits", sup.Limits(memory_mb=128))
    prefix = app_module.launcher_prefix()
    assert prefix and "runtime_launcher.py" in " ".join(prefix)


def test_limits_from_env(monkeypatch):
    monkeypatch.setenv("PROJECT_MEMORY_MB", "256")
    monkeypatch.setenv("PROJECT_CPU_SECONDS", "60")
    lim = sup.Limits.from_env()
    assert lim.memory_mb == 256 and lim.cpu_seconds == 60 and lim.any


# --------------------------------------------------------------------------- #
# app integration: run/stop through the real routes
# --------------------------------------------------------------------------- #


def _login(client):
    import re

    def token_from(html):
        m = re.search(r'name="csrf-token" content="([^"]+)"', html)
        if m:
            return m.group(1)
        m = re.search(r'name="csrf_token" value="([^"]+)"', html)
        return m.group(1) if m else ""

    token = token_from(client.get("/login").get_data(as_text=True))
    client.post("/login", data={"password": "123456", "csrf_token": token})
    token = token_from(client.get("/change-password").get_data(as_text=True))
    client.post("/change-password",
                data={"password": "test-password-1", "confirm": "test-password-1",
                      "csrf_token": token})
    return token_from(client.get("/").get_data(as_text=True))


def test_run_route_starts_and_stop_route_stops(project):
    name, p = project
    write_script(p, "main.py", "import time\nwhile True:\n    time.sleep(0.2)\n")
    with app_module.app.test_client() as client:
        token = _login(client)
        r = client.post("/p/%s/run" % name,
                        data={"entry": "main.py", "csrf_token": token})
        assert r.status_code == 302
        assert wait_until(lambda: app_module.status(name) == "running", timeout=20)
        pid = app_module.supervisor.pid_of(name)

        r = client.post("/p/%s/stop" % name, data={"csrf_token": token})
        assert r.status_code == 302
        assert wait_until(lambda: not sup.pid_alive(pid), timeout=15)


def test_second_run_while_running_does_not_duplicate(project):
    name, p = project
    write_script(p, "main.py", "import time\nwhile True:\n    time.sleep(0.2)\n")
    with app_module.app.test_client() as client:
        token = _login(client)
        client.post("/p/%s/run" % name, data={"entry": "main.py", "csrf_token": token})
        assert wait_until(lambda: app_module.status(name) == "running", timeout=20)
        pid = app_module.supervisor.pid_of(name)
        client.post("/p/%s/run" % name, data={"entry": "main.py", "csrf_token": token})
        time.sleep(0.5)
        assert app_module.supervisor.pid_of(name) == pid


def test_console_output_reaches_the_log(project):
    name, p = project
    write_script(p, "main.py", (
        "print('hello from the bot', flush=True)\n"
        "import time\nwhile True:\n    time.sleep(0.2)\n"))
    app_module.supervisor.start(name, [sys.executable, "-u", str(p / "main.py")],
                                cwd=p, env=os.environ.copy())
    assert wait_until(
        lambda: "hello from the bot" in app_module.project_log(name).read_tail(4000),
        timeout=15)


def test_clearlogs_route_empties_log(project):
    name, p = project
    app_module.append_log(name, "noise\n" * 50)
    with app_module.app.test_client() as client:
        token = _login(client)
        r = client.post("/p/%s/clearlogs" % name, data={"csrf_token": token})
        assert r.status_code == 302
    assert app_module.project_log(name).size() == 0


def test_autostart_marker_survives_and_restarts(project):
    name, p = project
    write_script(p, "main.py", "import time\nwhile True:\n    time.sleep(0.2)\n")
    with app_module.app.test_client() as client:
        token = _login(client)
        client.post("/p/%s/autostart" % name,
                    data={"entry": "main.py", "csrf_token": token})
    assert (p / "autostart").exists()

    # simulate a panel restart: nothing running, autostart set
    app_module.supervisor.shutdown(timeout=3)
    adopted, started = app_module.restore_processes()
    assert name in started
    assert wait_until(lambda: app_module.status(name) == "running", timeout=20)


def test_restore_adopts_instead_of_duplicating(project):
    """A live process must be adopted, not started a second time."""
    name, p = project
    write_script(p, "main.py", "import time\nwhile True:\n    time.sleep(0.2)\n")
    app_module.supervisor.start(name, [sys.executable, "-u", str(p / "main.py")],
                                cwd=p, env=os.environ.copy(), entry="main.py")
    assert wait_until(lambda: app_module.status(name) == "running")
    pid = app_module.supervisor.pid_of(name)

    # a fresh supervisor over the same state dir = a panel restart
    fresh = sup.Supervisor(app_module.supervisor.store.root)
    adopted = fresh.recover()
    assert name in adopted
    assert fresh.pid_of(name) == pid
    fresh.stop(name, timeout=5)


def test_shutdown_stops_everything(project):
    name, p = project
    write_script(p, "main.py", "import time\nwhile True:\n    time.sleep(0.2)\n")
    app_module.supervisor.start(name, [sys.executable, "-u", str(p / "main.py")],
                                cwd=p, env=os.environ.copy())
    assert wait_until(lambda: app_module.status(name) == "running")
    pid = app_module.supervisor.pid_of(name)
    app_module.supervisor.shutdown(timeout=5)
    assert wait_until(lambda: not sup.pid_alive(pid), timeout=10)


# --------------------------------------------------------------------------- #
# production server wiring
# --------------------------------------------------------------------------- #


def test_wsgi_module_exposes_app():
    import wsgi
    assert wsgi.app is app_module.app
    assert callable(wsgi.when_ready)
    assert callable(wsgi.post_fork)


def test_requirements_include_gunicorn():
    text = (ROOT_DIR / "requirements.txt").read_text(encoding="utf-8").lower()
    assert "gunicorn" in text


def test_dockerfile_uses_gunicorn():
    text = (ROOT_DIR / "Dockerfile").read_text(encoding="utf-8").lower()
    assert "gunicorn" in text
    assert "app.run" not in text


def test_railway_start_command_uses_gunicorn():
    import json as _json
    cfg = _json.loads((ROOT_DIR / "railway.json").read_text(encoding="utf-8"))
    assert "gunicorn" in cfg["deploy"]["startCommand"]
