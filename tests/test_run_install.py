"""Regression tests for the "I installed the requirements myself and Run still
will not start" report.

Three separate faults, each confirmed by reproducing it end to end before any
code was changed:

1. A manual install from Settings never recorded what it installed.
   ``do_install`` ran pip and set ``installs[name] = "ok"``, but it never wrote
   the ``.venv/.req-stamp`` file that ``ensure_requirements`` checks. So
   ``start_process`` saw no stamp and ran pip again on every single Run. The
   user had installed the packages, and the panel installed them again anyway,
   which is why Run looked broken and why it took ten seconds to do nothing.

2. A clean exit was reported as a crash. ``after_exit`` raised the warning
   "The process stopped unexpectedly" for *any* exit, including exit code 0. A
   script that printed its output and finished correctly was announced as a
   failure, so a working project looked broken.

3. The terminal was unreachable from the console. The console runs the project
   and the terminal runs commands, and they were two separate pages with no
   link between them, so a user asking "let me type a command" had no way to
   find the terminal from the place they were working.

The tests below pin all three, plus the behaviour that must NOT regress: a real
crash still warns, and a real missing dependency is still installed.
"""

import os
import re
import sys
import time
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

# app reads DATA_DIR at import time; without this the tests would write to the
# real data directory.
os.environ["DATA_DIR"] = str(ROOT_DIR / "_pytest_data_run")
os.environ.setdefault("PANEL_PASSWORD", "123456")
os.environ["CSRF_ENABLED"] = "1"
os.environ["SESSION_COOKIE_SECURE"] = "0"

import app as app_module  # noqa: E402

_TEMPLATES = Path(__file__).resolve().parent.parent / "templates"


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(autouse=True)
def clean_runtime(tmp_path_factory):
    import shutil

    import supervisor as sup

    scratch = tmp_path_factory.mktemp("runtime")
    original_store = app_module.supervisor.store
    app_module.supervisor.store = sup.StateStore(scratch)
    app_module.PASSWORD_FILE.unlink(missing_ok=True)
    app_module.login_throttle.reset()
    app_module.auto_fixed.clear()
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
    """A project directory with a requirements file and a working entry point."""
    name = "runproj"
    p = app_module.PROJECTS / name
    if p.exists():
        import shutil

        shutil.rmtree(p, ignore_errors=True)
    p.mkdir(parents=True, exist_ok=True)
    (p / "main.py").write_text("print('hello from the project')\n", encoding="utf-8")
    (p / "requirements.txt").write_text("", encoding="utf-8")
    yield name, p
    import shutil

    shutil.rmtree(p, ignore_errors=True)


def _wait_for(predicate, timeout=15.0, interval=0.2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return False


# --------------------------------------------------------------------------- #
# 1. a manual install must be recorded, so Run does not install again
# --------------------------------------------------------------------------- #


def test_manual_install_writes_the_requirements_stamp(project):
    """The Settings install button must leave the same stamp Run checks.

    This is the whole bug: without the stamp, ``ensure_requirements`` cannot
    know the user already installed the packages, so it installs them again.
    """
    name, p = project
    stamp = p / ".venv" / ".req-stamp"
    stamp.unlink(missing_ok=True)
    assert not stamp.exists()

    app_module.do_install(name, None)

    assert app_module.installs.get(name) == "ok"
    assert stamp.exists(), "a successful manual install must write the stamp"


def test_run_does_not_reinstall_after_a_manual_install(project):
    """After a manual install, Run must not invoke pip at all.

    The assertion is on elapsed time and on pip not appearing in the log,
    because the failure was a second pip run, not a wrong return value.
    """
    name, p = project
    (p / "requirements.txt").write_text("", encoding="utf-8")
    app_module.do_install(name, None)

    log = p / "console.log"
    log.unlink(missing_ok=True)

    started = time.time()
    ok = app_module.ensure_requirements(name)
    elapsed = time.time() - started

    assert ok is True
    # a real pip run takes seconds; a stamp hit is a file read
    assert elapsed < 2.0, "ensure_requirements re-ran pip after a manual install"
    text = log.read_text(encoding="utf-8") if log.exists() else ""
    assert "pip.exe install" not in text


def test_changed_requirements_file_invalidates_the_stamp(project):
    """The stamp is a content hash, so editing requirements must re-install.

    Pinning this stops the fix from turning into "never install again".
    """
    name, p = project
    (p / "requirements.txt").write_text("", encoding="utf-8")
    app_module.do_install(name, None)
    stamp = p / ".venv" / ".req-stamp"
    first = stamp.read_text(encoding="utf-8").strip()

    (p / "requirements.txt").write_text("# changed\n", encoding="utf-8")
    app_module.do_install(name, None)
    second = stamp.read_text(encoding="utf-8").strip()

    assert first != second, "the stamp must follow the requirements content"


# --------------------------------------------------------------------------- #
# 2. a clean exit is not a crash
# --------------------------------------------------------------------------- #


def test_clean_exit_is_reported_as_finished_not_crashed(project, monkeypatch):
    """Exit code 0 must not raise "The process stopped unexpectedly"."""
    name, p = project
    (p / "main.py").write_text("print('done')\n", encoding="utf-8")

    seen = []
    real = app_module.notify

    def spy(n, kind, title, body=""):
        seen.append((kind, title))
        return real(n, kind, title, body)

    monkeypatch.setattr(app_module, "notify", spy)

    assert app_module.start_process(name, "main.py") is True
    assert _wait_for(lambda: app_module.status(name) != "running", timeout=20)
    # after_exit sleeps briefly before it notifies, and an install also reports
    # "ok", so wait for this specific title rather than any ok
    assert _wait_for(
        lambda: any(t == app_module.t("notify_finished") for _, t in seen),
        timeout=10)

    kinds = [k for k, _ in seen]
    titles = [t for _, t in seen]
    assert "ok" in kinds, "a clean finish should be reported as ok"
    assert app_module.t("notify_exited") not in titles, (
        "a clean exit must not be reported as an unexpected stop"
    )
    assert app_module.t("notify_finished") in titles


def test_real_crash_still_warns(project, monkeypatch):
    """A non-zero exit must still warn. This is the behaviour that must not
    regress while fixing the false alarm above."""
    name, p = project
    (p / "main.py").write_text("raise SystemExit(3)\n", encoding="utf-8")

    seen = []
    real = app_module.notify

    def spy(n, kind, title, body=""):
        seen.append((kind, title))
        return real(n, kind, title, body)

    monkeypatch.setattr(app_module, "notify", spy)

    assert app_module.start_process(name, "main.py") is True
    assert _wait_for(lambda: app_module.status(name) != "running", timeout=20)
    assert _wait_for(
        lambda: any(t == app_module.t("notify_exited") for _, t in seen),
        timeout=10)

    titles = [t for _, t in seen]
    assert app_module.t("notify_exited") in titles, "a real crash must warn"


def test_syntax_error_is_reported_with_the_real_message(project, monkeypatch):
    """A crash the user can act on: the console must carry the actual error."""
    name, p = project
    (p / "main.py").write_text("def broken(\n    pass\n", encoding="utf-8")

    assert app_module.start_process(name, "main.py") is True
    assert _wait_for(lambda: app_module.status(name) != "running", timeout=20)

    text = app_module.project_log(name).read_tail(4000)
    assert "SyntaxError" in text
    assert "main.py" in text


def test_exit_code_is_recorded(project):
    """The console shows the exit code, so it has to be the real one."""
    name, p = project
    (p / "main.py").write_text("raise SystemExit(7)\n", encoding="utf-8")
    assert app_module.start_process(name, "main.py") is True
    assert _wait_for(lambda: app_module.status(name) != "running", timeout=20)

    # console_state() is a Flask view that jsonifies, so read the supervisor's
    # own state rather than calling it outside a request
    st = app_module.supervisor.state(name)
    assert st.last_exit == 7


# --------------------------------------------------------------------------- #
# 3. the terminal is reachable from the console
# --------------------------------------------------------------------------- #


def test_console_links_to_the_terminal():
    """The console toolbar must offer a way into the terminal."""
    html = (_TEMPLATES / "project.html").read_text(encoding="utf-8")
    assert "/terminal" in html, "the console has no link to the terminal page"


def test_terminal_runs_a_command_in_the_project(project):
    """The terminal itself works; this pins the backend contract."""
    import terminal as term

    name, p = project
    py = str(p / ".venv" / "Scripts" / "python.exe")
    if not Path(py).exists():
        pytest.skip("project venv not created in this environment")

    result = term.run("python main.py", p, python_exe=py)
    assert result.code == 0
    assert "hello from the project" in result.output


def test_terminal_refuses_a_path_outside_the_project(project):
    """A command that reaches for the panel's own secrets must be refused."""
    import terminal as term

    name, p = project
    with pytest.raises(term.TerminalError):
        term.run("cat ../../.panel_password", p)


def test_terminal_refuses_shell_operators(project):
    """One command per run: no chaining, no substitution."""
    import terminal as term

    name, p = project
    for command in ("ls; cat main.py", "ls && cat main.py", "echo $(whoami)"):
        with pytest.raises(term.TerminalError):
            term.run(command, p)


# --------------------------------------------------------------------------- #
# 4. the run route reports failure instead of pretending
# --------------------------------------------------------------------------- #


_TEST_PASSWORD = "RunTestPass2026!"


def _login(client):
    """Log in with a non-default password.

    The default password forces a change-password redirect on every
    authenticated request, which would make every route test look like a
    failure. Saving a real password first is what a real install does.
    """
    app_module.save_password(_TEST_PASSWORD)
    page = client.get("/login").get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', page)
    token = m.group(1) if m else ""
    client.post("/login", data={"password": _TEST_PASSWORD, "csrf_token": token})
    return token


def test_run_route_starts_the_project(project):
    """POST /run must actually start the process, not just redirect."""
    name, p = project
    client = app_module.app.test_client()
    app_module.app.config["TESTING"] = True
    _login(client)

    page = client.get("/p/%s" % name).get_data(as_text=True)
    m = re.search(r'name="csrf-token" content="([^"]+)"', page)
    token = m.group(1) if m else ""

    response = client.post("/p/%s/run" % name,
                           data={"entry": "main.py", "csrf_token": token})
    assert response.status_code == 302
    assert _wait_for(lambda: "hello from the project"
                     in app_module.project_log(name).read_tail(4000), timeout=20)


def test_run_route_refuses_a_missing_entry_file(project):
    """A wrong entry name must say so, not fail silently."""
    name, p = project
    client = app_module.app.test_client()
    app_module.app.config["TESTING"] = True
    _login(client)

    page = client.get("/p/%s" % name).get_data(as_text=True)
    m = re.search(r'name="csrf-token" content="([^"]+)"', page)
    token = m.group(1) if m else ""

    client.post("/p/%s/run" % name,
                data={"entry": "does_not_exist.py", "csrf_token": token})
    text = app_module.project_log(name).read_tail(4000)
    assert app_module.t("entry_missing") in text
