"""Regression tests for the UI bugs found while polishing the console.

Each test pins one real defect that was reproduced in a browser, so it cannot
come back silently:

1. the SSE stream replayed the whole log on top of the rendered page, so every
   line appeared twice;
2. the stream died with a 500 because a hop-by-hop ``Connection`` header was
   set and because ``request`` was read inside the generator;
3. the input counter carried over from the previous process, so a freshly
   started program showed "Inputs sent 3".
"""

import re
import shutil
import time

import pytest

import app as app_module
import console_io
import supervisor as sup


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def _token(html):
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


def _login(client):
    """Log in and clear the forced first-run password change."""
    token = _token(client.get("/login").get_data(as_text=True))
    client.post("/login", data={"password": "123456", "csrf_token": token})
    token = _token(client.get("/change-password").get_data(as_text=True))
    client.post("/change-password",
                data={"password": "test-password-1", "confirm": "test-password-1",
                      "csrf_token": token})


@pytest.fixture(autouse=True)
def isolated_runtime(tmp_path_factory):
    """Keep the supervisor state and the password file out of the real panel."""
    scratch = tmp_path_factory.mktemp("uifix-runtime")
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
    name = "uifix%d" % (int(time.time() * 1000) % 100000)
    p = app_module.PROJECTS / name
    shutil.rmtree(p, ignore_errors=True)
    app_module.project_path(name)
    yield name, p
    shutil.rmtree(p, ignore_errors=True)


# --------------------------------------------------------------------------- #
# 1. the stream must resume where the page stopped
# --------------------------------------------------------------------------- #

def test_project_page_reports_the_end_of_the_rendered_log(project):
    """log_offset is the byte position the page already showed."""
    name, p = project
    log = app_module.log_file(name)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("first line\nsecond line\n", encoding="utf-8")

    client = app_module.app.test_client()
    _login(client)
    html = client.get("/p/%s" % name).get_data(as_text=True)

    # the rendered page contains the log, and the offset equals its byte size
    assert "first line" in html
    assert "second line" in html
    size = log.stat().st_size
    m = re.search(r"/stream\?from=(\d+)", html)
    assert m, "the page must tell the stream where to resume"
    assert int(m.group(1)) == size, (
        "the stream must resume at the end of the rendered tail, not its start"
    )


def test_stream_does_not_replay_what_the_page_already_showed(project):
    """Starting the stream at the page's offset yields no duplicate bytes."""
    name, p = project
    log = app_module.log_file(name)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("alpha\nbeta\n", encoding="utf-8")
    size = log.stat().st_size

    client = app_module.app.test_client()
    _login(client)
    resp = client.get("/p/%s/stream?from=%d" % (name, size), buffered=False)

    # the response must open cleanly, and nothing already rendered is re-sent
    assert resp.status_code == 200
    assert resp.headers.get("Content-Type", "").startswith("text/event-stream")

    # append a new line and confirm only that new line is streamed. The first
    # events are status/install notices, so read until the log chunk arrives.
    with open(log, "a", encoding="utf-8") as fh:
        fh.write("gamma\n")
    try:
        seen = ""
        for _ in range(20):
            chunk = next(resp.response)
            text = chunk.decode("utf-8", "replace") if isinstance(chunk, bytes) else chunk
            seen += text
            if "gamma" in seen:
                break
        assert "gamma" in seen, "the new line must reach the stream"
        assert "alpha" not in seen and "beta" not in seen, (
            "the stream must not replay what the page already rendered"
        )
    finally:
        resp.close()


# --------------------------------------------------------------------------- #
# 2. the stream must not use hop-by-hop headers or touch request late
# --------------------------------------------------------------------------- #

def test_stream_response_has_no_hop_by_hop_connection_header(project):
    """Waitress rejects a WSGI app that sets Connection: it 500s the stream."""
    name, p = project
    client = app_module.app.test_client()
    _login(client)
    resp = client.get("/p/%s/stream?from=0" % name, buffered=False)
    try:
        assert resp.status_code == 200
        assert "Connection" not in resp.headers, (
            "Connection is hop-by-hop; PEP 3333 forbids the app setting it"
        )
    finally:
        resp.close()


def test_stream_reads_the_offset_before_the_generator_starts(project):
    """A bad `from` value must not raise inside the generator."""
    name, p = project
    client = app_module.app.test_client()
    _login(client)
    for bad in ("abc", "-5", "999999999999"):
        resp = client.get("/p/%s/stream?from=%s" % (name, bad), buffered=False)
        try:
            assert resp.status_code == 200, "from=%r must be clamped, not crash" % bad
        finally:
            resp.close()


# --------------------------------------------------------------------------- #
# 3. a new process starts with a clean input counter
# --------------------------------------------------------------------------- #

def test_input_counter_resets_when_a_new_process_binds():
    con = console_io.registry.get("counter-test")
    con.bind("gen-1", 1111)
    con._inputs_sent = 7  # simulate three inputs sent to the old process

    con.bind("gen-2", 2222)  # a restart mints a new generation
    snap = con.snapshot()

    assert snap["inputs_sent"] == 0, (
        "a freshly started process has received nothing yet"
    )
    assert snap["generation"] == "gen-2"
    assert snap["pid"] == 2222
    assert snap["waiting"] is False
    assert snap["prompt"] == ""


def test_input_counter_reset_does_not_leak_between_projects():
    a = console_io.registry.get("counter-a")
    b = console_io.registry.get("counter-b")
    a.bind("gen-a", 11)
    b.bind("gen-b", 22)
    a._inputs_sent = 5

    b.bind("gen-b2", 33)
    assert b.snapshot()["inputs_sent"] == 0
    assert a.snapshot()["inputs_sent"] == 5, "one project must not reset another"
