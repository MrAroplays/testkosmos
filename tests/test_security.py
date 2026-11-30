"""
Security regression tests for AroPyHost.

Run:  .venv\\Scripts\\python.exe -m pytest tests -v

Every test drives the real Flask app through its test client, so the
before_request hooks, error handlers and route bodies are all exercised.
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

# the app reads DATA_DIR at import time, so point it at a scratch tree first
TEST_DATA = ROOT_DIR / "_pytest_data"
os.environ["DATA_DIR"] = str(TEST_DATA)
os.environ.setdefault("PANEL_PASSWORD", "123456")
os.environ["CSRF_ENABLED"] = "1"
os.environ["SESSION_COOKIE_SECURE"] = "0"

import app as app_module  # noqa: E402
import security as sec  # noqa: E402


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(autouse=True)
def reset_state():
    """Every test starts from the shipped default password and a clean limiter.

    Without this, the first test that changes the password (or trips the
    lockout) would leak into every test after it.
    """
    app_module.PASSWORD_FILE.unlink(missing_ok=True)
    app_module.login_throttle.reset()
    yield
    app_module.PASSWORD_FILE.unlink(missing_ok=True)
    app_module.login_throttle.reset()


@pytest.fixture()
def client():
    app_module.app.config.update(TESTING=True)
    with app_module.app.test_client() as c:
        yield c


@pytest.fixture()
def authed(client):
    """A logged-in client with a valid CSRF token."""
    return login(client)


def make_project(client, name="proj1"):
    """A fresh project directory, wiped first so reruns start clean."""
    import shutil
    p = app_module.PROJECTS / name
    if p.exists():
        shutil.rmtree(p, ignore_errors=True)
    return app_module.project_path(name)


def login(client, password="123456"):
    """Log in, then clear the forced password change by setting a real one."""
    page = client.get("/login")
    token = extract_csrf(page)
    resp = client.post("/login", data={"password": password, "csrf_token": token})
    assert resp.status_code in (302, 200), resp.status_code

    # the panel forces a password change while the default is in use
    if app_module.is_default_password():
        page = client.get("/change-password")
        token = extract_csrf(page)
        client.post("/change-password",
                    data={"password": "test-password-1", "confirm": "test-password-1",
                          "csrf_token": token})
    page = client.get("/")
    client.csrf = extract_csrf(page)
    return client


def extract_csrf(response):
    import re
    html = response.get_data(as_text=True)
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""





def zip_bytes(entries):
    """Build an in-memory zip. entries: list of (name, bytes) or (name, None) for dirs."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            if data is None:
                z.writestr(zipfile.ZipInfo(name if name.endswith("/") else name + "/"), b"")
            else:
                z.writestr(name, data)
    return buf.getvalue()


# --------------------------------------------------------------------------- #
# path containment unit tests
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("bad", [
    "../etc/passwd",
    "../../secret",
    "a/../../b",
    "/etc/passwd",
    "//server/share/x",
    "C:/Windows/system32",
    "C:\\Windows\\system32",
    "~/secrets",
    "file.py:stream",
    "foo\x00bar",
    "CON",
    "nul.txt",
    "trailing.",
    "inner space/name.",
])
def test_normalize_rel_rejects(bad):
    with pytest.raises(sec.UnsafePath):
        sec.normalize_rel(bad)


@pytest.mark.parametrize("good,expected", [
    ("", ""),
    (".", ""),
    ("a/b/c.py", "a/b/c.py"),
    ("a\\b\\c.py", "a/b/c.py"),
    ("./a/./b", "a/b"),
    ("folder/", "folder"),
])
def test_normalize_rel_accepts(good, expected):
    assert sec.normalize_rel(good) == expected


def test_resolve_inside_blocks_escape(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    with pytest.raises(sec.UnsafePath):
        sec.resolve_inside(root, "../outside.txt")
    assert sec.resolve_inside(root, "ok.txt") == (root / "ok.txt").resolve()


def test_is_inside_sibling_prefix(tmp_path):
    root = tmp_path / "proj"
    sibling = tmp_path / "proj-evil"
    root.mkdir()
    sibling.mkdir()
    assert sec.is_inside(root, root / "a.txt")
    assert not sec.is_inside(root, sibling / "a.txt")


# --------------------------------------------------------------------------- #
# CSRF
# --------------------------------------------------------------------------- #


def test_post_without_csrf_is_rejected(client):
    login(client)
    resp = client.post("/api/projects", data={"name": "nocsrf"})
    assert resp.status_code == 400
    assert not (app_module.PROJECTS / "nocsrf").exists()


def test_json_post_without_csrf_is_rejected(client):
    login(client)
    make_project(client, "csrfjson")
    resp = client.post("/p/csrfjson/api/mkdir", json={"path": "", "name": "newdir"})
    assert resp.status_code == 400
    assert resp.get_json()["error"] == "csrf"


def test_post_with_csrf_succeeds(client):
    login(client)
    resp = client.post("/api/projects", data={"name": "withcsrf", "csrf_token": client.csrf})
    assert resp.status_code == 302
    assert (app_module.PROJECTS / "withcsrf").is_dir()


def test_json_post_with_csrf_header_succeeds(client):
    login(client)
    make_project(client, "csrfhdr")
    resp = client.post("/p/csrfhdr/api/mkdir",
                       json={"path": "", "name": "newdir"},
                       headers={"X-CSRF-Token": client.csrf})
    assert resp.status_code == 200
    assert (app_module.PROJECTS / "csrfhdr" / "newdir").is_dir()


def test_wrong_csrf_token_rejected(client):
    login(client)
    make_project(client, "csrfbad")
    resp = client.post("/p/csrfbad/api/mkdir",
                       json={"path": "", "name": "x"},
                       headers={"X-CSRF-Token": "not-the-token"})
    assert resp.status_code == 400


def test_token_from_another_session_rejected(client):
    login(client)
    other = app_module.app.test_client()
    login(other)
    make_project(client, "csrfother")
    resp = client.post("/p/csrfother/api/mkdir",
                       json={"path": "", "name": "x"},
                       headers={"X-CSRF-Token": other.csrf})
    assert resp.status_code == 400


def test_logout_requires_post(client):
    login(client)
    assert client.get("/logout").status_code == 405
    resp = client.post("/logout", data={"csrf_token": client.csrf})
    assert resp.status_code == 302
    assert client.get("/").status_code == 302  # back to login


# --------------------------------------------------------------------------- #
# login throttling
# --------------------------------------------------------------------------- #


def test_login_lockout_after_repeated_failures(client):
    app_module.login_throttle.reset()
    page = client.get("/login")
    token = extract_csrf(page)

    codes = []
    for _ in range(6):
        r = client.post("/login", data={"password": "wrong", "csrf_token": token})
        codes.append(r.status_code)

    assert 429 in codes, codes
    # even the right password is refused while the cooldown is running
    r = client.post("/login", data={"password": "test-password-1", "csrf_token": token})
    assert r.status_code == 429
    app_module.login_throttle.reset()


def test_successful_login_clears_failures():
    throttle = sec.LoginThrottle(max_attempts=3, window=60, base_lockout=10)
    ip = "1.2.3.4"
    throttle.fail(ip)
    throttle.fail(ip)
    assert throttle.retry_after(ip) == 0
    throttle.succeed(ip)
    throttle.fail(ip)
    assert throttle.retry_after(ip) == 0  # counter was reset


def test_lockout_doubles_and_caps():
    now = [1000.0]
    throttle = sec.LoginThrottle(max_attempts=2, window=60, base_lockout=10,
                                 max_lockout=25, clock=lambda: now[0])
    ip = "9.9.9.9"
    throttle.fail(ip)
    first = throttle.fail(ip)
    assert first == 10
    now[0] += 11
    throttle.fail(ip)
    second = throttle.fail(ip)
    assert second == 20
    now[0] += 21
    throttle.fail(ip)
    third = throttle.fail(ip)
    assert third == 25  # capped


def test_global_throttle_trips_across_ips():
    now = [0.0]
    throttle = sec.LoginThrottle(max_attempts=100, window=60, global_max=5,
                                 global_window=60, global_lockout=30,
                                 clock=lambda: now[0])
    for i in range(5):
        throttle.fail("10.0.0.%d" % i)
    assert throttle.retry_after("10.0.0.99") > 0


# --------------------------------------------------------------------------- #
# session security
# --------------------------------------------------------------------------- #


def test_session_cookie_flags(client):
    page = client.get("/login")
    cookies = page.headers.getlist("Set-Cookie")
    session_cookie = [c for c in cookies if c.startswith(sec.SESSION_COOKIE_NAME + "=")]
    assert session_cookie, cookies
    value = session_cookie[0]
    assert "HttpOnly" in value
    assert "SameSite=Lax" in value


def test_session_id_rotates_on_login(client):
    client.get("/login")
    before = client.get_cookie(sec.SESSION_COOKIE_NAME)
    login(client)
    after = client.get_cookie(sec.SESSION_COOKIE_NAME)
    assert before is not None and after is not None
    assert before.value != after.value


def test_csrf_token_rotates_on_login(client):
    page = client.get("/login")
    pre = extract_csrf(page)
    login(client)
    assert client.csrf and client.csrf != pre


def test_secure_cookie_added_on_https(client, monkeypatch):
    """On an https request the session cookie carries Secure.

    The suite pins SESSION_COOKIE_SECURE=0 globally so the http tests are
    deterministic; clearing it here exercises the auto-detect path, which is
    what an unconfigured https deployment uses.
    """
    monkeypatch.delenv("SESSION_COOKIE_SECURE", raising=False)
    resp = client.get("/login", base_url="https://example.test")
    cookies = resp.headers.getlist("Set-Cookie")
    session_cookie = [c for c in cookies if c.startswith(sec.SESSION_COOKIE_NAME + "=")]
    assert session_cookie, cookies
    assert "Secure" in session_cookie[0]


def test_explicit_secure_env_overrides_autodetect(client, monkeypatch):
    monkeypatch.setenv("SESSION_COOKIE_SECURE", "0")
    resp = client.get("/login", base_url="https://example.test")
    cookies = resp.headers.getlist("Set-Cookie")
    session_cookie = [c for c in cookies if c.startswith(sec.SESSION_COOKIE_NAME + "=")]
    assert session_cookie
    assert "Secure" not in session_cookie[0]


def test_secure_cookie_absent_on_plain_http(client):
    resp = client.get("/login")
    cookies = resp.headers.getlist("Set-Cookie")
    session_cookie = [c for c in cookies if c.startswith(sec.SESSION_COOKIE_NAME + "=")]
    assert session_cookie
    assert "Secure" not in session_cookie[0]


def test_security_headers_present(client):
    resp = client.get("/login")
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]


def test_idle_session_expires(client):
    login(client)
    with client.session_transaction() as s:
        s["_seen"] = int(time.time()) - (app_module.app.config["SESSION_IDLE_SECONDS"] + 10)
    resp = client.get("/")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_absolute_session_expires(client):
    login(client)
    with client.session_transaction() as s:
        s["_born"] = int(time.time()) - (app_module.app.config["SESSION_ABSOLUTE_SECONDS"] + 10)
    resp = client.get("/")
    assert resp.status_code == 302


# --------------------------------------------------------------------------- #
# password storage
# --------------------------------------------------------------------------- #


def test_password_is_hashed_on_disk():
    app_module.save_password("a-real-password")
    stored = app_module.PASSWORD_FILE.read_text(encoding="utf-8")
    assert stored.startswith("pbkdf2_sha256$")
    assert "a-real-password" not in stored
    assert sec.verify_password("a-real-password", stored)
    assert not sec.verify_password("wrong", stored)


def test_legacy_plaintext_still_verifies():
    assert sec.verify_password("plain123", "plain123")
    assert not sec.verify_password("nope", "plain123")


def test_legacy_plaintext_migrated_in_place():
    app_module.PASSWORD_FILE.write_text("legacy-pass", encoding="utf-8")
    app_module.migrate_password_storage()
    stored = app_module.PASSWORD_FILE.read_text(encoding="utf-8")
    assert stored.startswith("pbkdf2_sha256$")
    assert sec.verify_password("legacy-pass", stored)


# --------------------------------------------------------------------------- #
# upload: plain files
# --------------------------------------------------------------------------- #


def test_upload_plain_file(client):
    login(client)
    make_project(client, "up1")
    data = {
        "path": "",
        "files": (io.BytesIO(b"print('hi')"), "hello.py"),
        "relpaths": "hello.py",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/up1/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)
    assert (app_module.PROJECTS / "up1" / "hello.py").read_bytes() == b"print('hi')"


def test_upload_traversal_filename_blocked(client):
    login(client)
    make_project(client, "up2")
    data = {
        "path": "",
        "files": (io.BytesIO(b"pwned"), "x.py"),
        "relpaths": "../../../../escape.py",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/up2/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 200
    body = r.get_json()
    assert body["saved"] == []
    assert not (app_module.PROJECTS / "escape.py").exists()
    assert not (ROOT_DIR / "escape.py").exists()


def test_upload_absolute_relpath_blocked(client):
    login(client)
    make_project(client, "up3")
    data = {
        "path": "",
        "files": (io.BytesIO(b"pwned"), "x.py"),
        "relpaths": "/etc/cron.d/evil",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/up3/api/upload", data=data, content_type="multipart/form-data")
    assert r.get_json()["saved"] == []


# --------------------------------------------------------------------------- #
# upload: zip
# --------------------------------------------------------------------------- #


def test_upload_zip_ok(client):
    login(client)
    make_project(client, "z1")
    payload = zip_bytes([("pkg/a.py", b"a=1"), ("pkg/sub/b.py", b"b=2")])
    data = {
        "path": "",
        "files": (io.BytesIO(payload), "bundle.zip"),
        "relpaths": "bundle.zip",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/z1/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 200, r.get_data(as_text=True)
    proj = app_module.PROJECTS / "z1"
    assert (proj / "pkg" / "a.py").read_bytes() == b"a=1"
    assert (proj / "pkg" / "sub" / "b.py").read_bytes() == b"b=2"


def test_upload_zip_slip_blocked(client):
    login(client)
    make_project(client, "z2")
    payload = zip_bytes([("../../zipslip.py", b"pwned")])
    data = {
        "path": "",
        "files": (io.BytesIO(payload), "evil.zip"),
        "relpaths": "evil.zip",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/z2/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 400
    assert "zip" in r.get_json()["error"].lower()
    assert not (app_module.PROJECTS / "zipslip.py").exists()
    assert not (ROOT_DIR / "zipslip.py").exists()


def test_upload_zip_absolute_path_blocked(client):
    login(client)
    make_project(client, "z3")
    payload = zip_bytes([("/tmp/abs.py", b"pwned")])
    data = {
        "path": "",
        "files": (io.BytesIO(payload), "evil.zip"),
        "relpaths": "evil.zip",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/z3/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 400


def test_upload_zip_symlink_blocked(client):
    login(client)
    make_project(client, "z4")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        info = zipfile.ZipInfo("link.py")
        info.external_attr = (0o120777 << 16)  # symlink
        z.writestr(info, "../../../etc/passwd")
    data = {
        "path": "",
        "files": (io.BytesIO(buf.getvalue()), "link.zip"),
        "relpaths": "link.zip",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/z4/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 400
    assert "symbolic link" in r.get_json()["error"]


def test_upload_zip_too_many_entries(client, monkeypatch):
    login(client)
    make_project(client, "z5")
    monkeypatch.setattr(sec.Limits, "max_zip_entries", 5)
    payload = zip_bytes([("f%d.py" % i, b"x") for i in range(10)])
    data = {
        "path": "",
        "files": (io.BytesIO(payload), "many.zip"),
        "relpaths": "many.zip",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/z5/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 400
    assert "too many entries" in r.get_json()["error"]


def test_upload_zip_bomb_declared_size(client, monkeypatch):
    login(client)
    make_project(client, "z6")
    monkeypatch.setattr(sec.Limits, "max_zip_unpacked", 1024)
    payload = zip_bytes([("big.bin", b"\0" * 5000)])
    data = {
        "path": "",
        "files": (io.BytesIO(payload), "bomb.zip"),
        "relpaths": "bomb.zip",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/z6/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 400
    assert "more than" in r.get_json()["error"]


def test_upload_zip_ratio_bomb(client, monkeypatch):
    login(client)
    make_project(client, "z7")
    monkeypatch.setattr(sec.Limits, "max_zip_ratio", 5)
    payload = zip_bytes([("squash.bin", b"\0" * (2 * 1024 * 1024))])
    data = {
        "path": "",
        "files": (io.BytesIO(payload), "ratio.zip"),
        "relpaths": "ratio.zip",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/z7/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 400
    assert "compression ratio" in r.get_json()["error"]


def test_upload_zip_cannot_overwrite_itself(client):
    login(client)
    make_project(client, "z8")
    payload = zip_bytes([("keep.py", b"original")])
    data = {
        "path": "",
        "files": (io.BytesIO(payload), "self.zip"),
        "relpaths": "self.zip",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/z8/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 200


# --------------------------------------------------------------------------- #
# extract endpoint
# --------------------------------------------------------------------------- #


def test_extract_ok(client):
    login(client)
    proj = make_project(client, "e1")
    (proj / "a.zip").write_bytes(zip_bytes([("x.py", b"1")]))
    r = client.post("/p/e1/api/extract", json={"path": "a.zip"},
                    headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert (proj / "x.py").read_bytes() == b"1"


def test_extract_zip_slip_blocked(client):
    login(client)
    proj = make_project(client, "e2")
    (proj / "evil.zip").write_bytes(zip_bytes([("../../evil.py", b"pwned")]))
    r = client.post("/p/e2/api/extract", json={"path": "evil.zip"},
                    headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 400
    assert not (app_module.PROJECTS / "evil.py").exists()


def test_extract_dest_outside_project_blocked(client):
    login(client)
    proj = make_project(client, "e3")
    (proj / "a.zip").write_bytes(zip_bytes([("x.py", b"1")]))
    r = client.post("/p/e3/api/extract", json={"path": "a.zip", "dest": "../../outside"},
                    headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 400
    assert not (app_module.PROJECTS / "outside").exists()


def test_extract_into_reserved_dir_blocked(client):
    login(client)
    proj = make_project(client, "e4")
    (proj / "a.zip").write_bytes(zip_bytes([(".venv/evil.py", b"x")]))
    r = client.post("/p/e4/api/extract", json={"path": "a.zip"},
                    headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 200
    assert not (proj / ".venv" / "evil.py").exists()


def test_extract_corrupt_zip(client):
    login(client)
    proj = make_project(client, "e5")
    (proj / "bad.zip").write_bytes(b"not a zip at all")
    r = client.post("/p/e5/api/extract", json={"path": "bad.zip"},
                    headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 400


def test_legacy_upload_zip_slip_blocked(client):
    login(client)
    make_project(client, "e6")
    payload = zip_bytes([("../../legacy_evil.py", b"pwned")])
    data = {"file": (io.BytesIO(payload), "evil.zip"), "csrf_token": client.csrf}
    r = client.post("/p/e6/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 302  # redirects with a flash, does not extract
    assert not (app_module.PROJECTS / "legacy_evil.py").exists()


# --------------------------------------------------------------------------- #
# other file-manager guards
# --------------------------------------------------------------------------- #


def test_mkdir_traversal_blocked(client):
    login(client)
    make_project(client, "m1")
    r = client.post("/p/m1/api/mkdir", json={"path": "", "name": "../escape"},
                    headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 400


def test_newfile_traversal_blocked(client):
    login(client)
    make_project(client, "m2")
    r = client.post("/p/m2/api/newfile",
                    json={"path": "", "name": "ok.py", "content": "x"},
                    headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 200
    r = client.post("/p/m2/api/newfile",
                    json={"path": "../../", "name": "escape.py", "content": "x"},
                    headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 400


def test_delete_project_root_blocked(client):
    login(client)
    make_project(client, "m3")
    r = client.post("/p/m3/api/delete", json={"path": ""},
                    headers={"X-CSRF-Token": client.csrf})
    assert r.status_code == 400
    assert (app_module.PROJECTS / "m3").is_dir()


def test_reserved_file_not_readable(client):
    login(client)
    make_project(client, "m4")
    r = client.get("/p/m4/api/raw?path=.env")
    assert r.status_code == 404


def test_install_rejects_option_injection(client):
    login(client)
    make_project(client, "m5")
    r = client.post("/p/m5/install",
                    data={"package": "--index-url http://evil.example/simple",
                          "csrf_token": client.csrf})
    assert r.status_code == 302
    assert app_module.installs.get("m5") != "running"


@pytest.mark.parametrize("spec,ok", [
    ("requests", True),
    ("requests==2.32.3", True),
    ("python-telegram-bot>=20.0", True),
    ("uvicorn[standard]", True),
    ("--index-url http://evil", False),
    ("-r /etc/passwd", False),
    ("pkg; rm -rf /", False),
    ("pkg && curl evil", False),
    ("", False),
])
def test_valid_package(spec, ok):
    assert app_module.valid_package(spec) is ok


# --------------------------------------------------------------------------- #
# request size ceiling
# --------------------------------------------------------------------------- #


def test_oversized_request_rejected(client):
    login(client)
    make_project(client, "big1")
    original = app_module.app.config["MAX_CONTENT_LENGTH"]
    app_module.app.config["MAX_CONTENT_LENGTH"] = 1024
    try:
        data = {
            "path": "",
            "files": (io.BytesIO(b"x" * 5000), "big.bin"),
            "relpaths": "big.bin",
            "csrf_token": client.csrf,
        }
        r = client.post("/p/big1/api/upload", data=data, content_type="multipart/form-data")
        assert r.status_code == 413
        assert r.get_json()["error"] == "too_large"
    finally:
        app_module.app.config["MAX_CONTENT_LENGTH"] = original


def test_oversized_single_file_skipped(client, monkeypatch):
    """A file under the request ceiling but over the per-file ceiling is skipped."""
    login(client)
    make_project(client, "big2")
    monkeypatch.setattr(sec.Limits, "max_file_bytes", 100)
    data = {
        "path": "",
        "files": (io.BytesIO(b"x" * 500), "big.bin"),
        "relpaths": "big.bin",
        "csrf_token": client.csrf,
    }
    r = client.post("/p/big2/api/upload", data=data, content_type="multipart/form-data")
    assert r.status_code == 200
    assert r.get_json()["saved"] == []
    assert not (app_module.PROJECTS / "big2" / "big.bin").exists()
