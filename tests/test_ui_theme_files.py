"""Regression tests for the file-manager, logo removal and theme change.

Three separate reports from the user, each with a real cause:

1. "the files section does not show files" — the file manager's markup is
   emitted inside base.html's content block, which is rendered *before* the
   script that defines window.apiFetch. Its initial load() therefore ran while
   apiFetch was still undefined, threw a TypeError, and load()'s bare
   ``catch(e){ entries = [] }`` swallowed it. The list rendered "empty folder"
   while the API was returning the files the whole time. Two things are
   asserted here: the initial load is deferred past DOMContentLoaded, and a
   failed load is reported instead of silently rendering an empty folder.

2. "remove all the logos" — every logo reference and the image files are gone,
   and the brand is a typographic monogram instead.

3. "change the theme" — dark is black + gold, light is graphite + tiffany blue.
   The assertions read the declared tokens rather than hardcoded hexes so the
   palette can be tuned without rewriting the test, but they do pin the hue
   families: gold must be warm (red >= green > blue) and the light accent must
   be a blue-green (blue > red).
"""

import os
import re
import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

# app reads DATA_DIR at import time. Without this the tests would write to the
# real data directory and overwrite the panel password, which is exactly what
# happened once while this file was being written.
os.environ["DATA_DIR"] = str(ROOT_DIR / "_pytest_data_theme")
os.environ.setdefault("PANEL_PASSWORD", "123456")
os.environ["CSRF_ENABLED"] = "1"
os.environ["SESSION_COOKIE_SECURE"] = "0"

import app as app_module  # noqa: E402

# Anchor on this file: several fixtures repoint app.ROOT at a scratch directory,
# so the stylesheet has to be found relative to the repository, not to ROOT.
_STATIC = Path(__file__).resolve().parent.parent / "static"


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
    yield
    try:
        app_module.supervisor.shutdown(timeout=3)
    except Exception:
        pass
    app_module.supervisor.store = original_store
    app_module.PASSWORD_FILE.unlink(missing_ok=True)
    shutil.rmtree(scratch, ignore_errors=True)


@pytest.fixture()
def client():
    app_module.app.config["TESTING"] = True
    return app_module.app.test_client()


@pytest.fixture()
def project(tmp_path):
    import shutil
    import time

    name = "th%d" % (int(time.time() * 1000) % 100000)
    p = app_module.PROJECTS / name
    shutil.rmtree(p, ignore_errors=True)
    app_module.project_path(name)
    yield name, p
    shutil.rmtree(p, ignore_errors=True)


def _token(html):
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


def login(client):
    token = _token(client.get("/login").get_data(as_text=True))
    client.post("/login", data={"password": "123456", "csrf_token": token})
    token = _token(client.get("/change-password").get_data(as_text=True))
    client.post("/change-password",
                data={"password": "test-password-1", "confirm": "test-password-1",
                      "csrf_token": token})
    return _token(client.get("/").get_data(as_text=True))


# --------------------------------------------------------------------------- #
# 1. the file manager actually lists files
# --------------------------------------------------------------------------- #


def test_api_files_returns_what_is_on_disk(client, project):
    """The API was never the problem; pin it so it stays that way."""
    name, path = project
    login(client)
    (path / "main.py").write_text("print(1)\n", encoding="utf-8")
    (path / "requirements.txt").write_text("flask\n", encoding="utf-8")
    (path / "pkg").mkdir()
    (path / "pkg" / "util.py").write_text("x = 1\n", encoding="utf-8")

    resp = client.get("/p/%s/api/files?path=" % name)
    assert resp.status_code == 200
    entries = resp.get_json()["entries"]
    names = {e["name"] for e in entries}
    assert {"main.py", "requirements.txt", "pkg"} <= names

    # directories sort first, then files, each alphabetically
    assert entries[0]["dir"] is True

    # a subdirectory lists its own contents
    sub = client.get("/p/%s/api/files?path=pkg" % name).get_json()["entries"]
    assert [e["name"] for e in sub] == ["util.py"]


def test_initial_load_waits_for_apifetch(client, project):
    """The bug: load('') ran before base.html defined window.apiFetch.

    The file manager's script is inside the content block, which base.html
    emits before the CSRF/apiFetch script. A bare load('') at the end of the
    IIFE therefore called an undefined function. It must be deferred.
    """
    name, _ = project
    login(client)
    html = client.get("/p/%s" % name).get_data(as_text=True)

    # the deferral is present
    assert "document.readyState === 'loading'" in html
    assert "DOMContentLoaded" in html

    # and there is no bare top-level load('') left at the end of the IIFE
    tail = html[html.rindex("load('')") - 400:html.rindex("load('')") + 200]
    assert "DOMContentLoaded" in tail or "readyState" in tail


def test_failed_load_is_reported_not_silently_empty(client, project):
    """A swallowed error is how this bug survived: the folder looked empty."""
    name, _ = project
    login(client)
    html = client.get("/p/%s" % name).get_data(as_text=True)

    # the catch block must not be a bare `catch(e){ entries = []; }`
    assert "catch(e){ entries = []; }" not in html
    assert "console.error" in html
    # the message reaches the page through tojson, so it is \uXXXX-escaped
    assert "loadFailed:" in html
    assert "alert(I18N.loadFailed" in html


def test_load_failure_message_is_translated(client, project):
    """The message is rendered through tojson, so compare the decoded value."""
    import json

    name, _ = project
    login(client)

    def message(html):
        line = [l for l in html.splitlines() if "loadFailed:" in l][0]
        raw = line.split("loadFailed:", 1)[1].strip().rstrip(",")
        return json.loads(raw)

    assert message(client.get("/p/%s" % name).get_data(as_text=True)) == \
        "فهرست فایل‌ها بارگذاری نشد."

    client.get("/lang/en")
    assert message(client.get("/p/%s" % name).get_data(as_text=True)) == \
        "Could not load the file list."


def test_filenames_are_bidi_isolated():
    """".runtime" rendered as "runtime." inside an RTL row: a wrong filename."""
    css = (_STATIC / "style.css").read_text(encoding="utf-8")
    block = css[css.index(".fm-name span{"):]
    block = block[:block.index("}")]
    assert "direction:ltr" in block
    assert "unicode-bidi:isolate" in block


# --------------------------------------------------------------------------- #
# 2. no logos anywhere
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("page", ["/login", "/"])
def test_no_logo_images_in_pages(client, page):
    login(client)
    html = client.get(page).get_data(as_text=True)
    assert "logo-512" not in html
    assert "logo-192" not in html
    assert "logo-64" not in html
    assert "favicon" not in html
    assert "apple-touch-icon" not in html
    assert "brand-logo" not in html
    assert "login-logo" not in html
    assert "empty-logo" not in html


def test_logo_files_are_deleted():
    static = _STATIC
    for name in ("logo-512.png", "logo-192.png", "logo-64.png",
                 "favicon.png", "apple-touch-icon.png"):
        assert not (static / name).exists(), "%s should be gone" % name


def test_brand_is_a_typographic_monogram(client):
    login(client)
    html = client.get("/").get_data(as_text=True)
    assert 'class="brand-mark"' in html
    # the monogram is the first letter of the app name, not an image
    assert 'aria-hidden="true">A<' in html


# --------------------------------------------------------------------------- #
# 3. the theme
# --------------------------------------------------------------------------- #


def _token_block(css, selector):
    """Return the declarations of the first block for `selector`."""
    i = css.index(selector)
    block = css[i:css.index("}", i)]
    return dict(re.findall(r"--([\w-]+)\s*:\s*([^;]+);", block))


def _hex(value):
    value = value.strip()
    assert value.startswith("#") and len(value) == 7, value
    return tuple(int(value[i:i + 2], 16) for i in (1, 3, 5))


def test_dark_theme_is_black_with_gold():
    css = (_STATIC / "style.css").read_text(encoding="utf-8")
    dark = _token_block(css, ":root{")

    bg = _hex(dark["bg"])
    assert max(bg) <= 0x12, "dark background must be near-black, got %s" % (dark["bg"],)

    r, g, b = _hex(dark["accent"])
    assert r > g > b, "the dark accent must be gold (r>g>b), got %s" % (dark["accent"],)
    assert r >= 0xb0, "gold must be bright enough to read on black"

    # text on the accent has to be dark, or gold buttons glare
    on = _hex(dark["on-accent"])
    assert max(on) <= 0x33


def test_light_theme_is_graphite_with_tiffany_blue():
    css = (_STATIC / "style.css").read_text(encoding="utf-8")
    light = _token_block(css, '[data-theme="light"]{')

    bg = _hex(light["bg"])
    assert 0xa0 <= min(bg), "light background must be a real grey, got %s" % (light["bg"],)
    assert max(bg) <= 0xe8, "light background must not be white glare"

    r, g, b = _hex(light["accent"])
    assert b > r, "the light accent must be blue-green, got %s" % (light["accent"],)
    assert g > r, "tiffany blue needs green above red, got %s" % (light["accent"],)

    # the accent has to be dark enough to carry white text
    assert max(_hex(light["accent"])) <= 0xa0


def test_no_crimson_left_in_the_palette():
    css = (_STATIC / "style.css").read_text(encoding="utf-8")
    for old in ("#b81d34", "#d92642", "#e8495f", "#a8172c", "#c01c33",
                "#8f1224", "#6d0d1b", "184,29,52", "217,38,66", "168,23,44"):
        assert old not in css, "old crimson %s is still in the stylesheet" % old


def test_theme_color_meta_follows_the_theme(client):
    login(client)
    html = client.get("/").get_data(as_text=True)
    # the meta is set from the resolved theme, after localStorage is read
    assert "meta[name=\"theme-color\"]" in html
    assert "'#cdd2d7' : '#0a0a0b'" in html


def test_six_stat_cards_fill_two_even_rows():
    """auto-fit gave four columns and left a hole in the second row."""
    css = (_STATIC / "style.css").read_text(encoding="utf-8")
    block = css[css.index(".stats{"):]
    block = block[:block.index("}")]
    assert "repeat(3, minmax(0, 1fr))" in block

# --------------------------------------------------------------------------- #
# 4. a template really writes files, and they show up in the file manager
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("template,expected", [
    ("python", {"main.py", "README.md"}),
    ("bot", {"main.py", ".env", "requirements.txt", "README.md"}),
    ("flask", {"app.py", ".env", "requirements.txt", "README.md"}),
    ("fastapi", {"main.py", ".env", "requirements.txt", "README.md"}),
])
def test_template_creates_real_files(client, template, expected):
    """The report: "when you make a ready template, nothing shows up there".

    The template path was fine; the file manager simply never rendered what
    the API returned. This pins the whole chain: POST creates the files on
    disk, and the API the file manager calls lists them.
    """
    import shutil
    import time

    name = "tp%s%d" % (template, int(time.time() * 1000) % 10000)
    path = app_module.PROJECTS / name
    shutil.rmtree(path, ignore_errors=True)
    try:
        login(client)
        token = _token(client.get("/").get_data(as_text=True))
        resp = client.post("/api/projects",
                           data={"name": name, "template": template,
                                 "csrf_token": token})
        assert resp.status_code == 302

        on_disk = {p.name for p in path.iterdir()}
        assert expected <= on_disk, "template %s wrote %s" % (template, on_disk)

        entries = client.get("/p/%s/api/files?path=" % name).get_json()["entries"]
        listed = {e["name"] for e in entries}
        assert expected <= listed, "file manager would show %s" % (listed)

        # the entry file the template declares is really there
        import templates_lib
        entry = templates_lib.TEMPLATES[template]["entry"]
        assert (path / entry).is_file()
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_runtime_dir_is_hidden_from_the_file_manager(client, project):
    """.runtime is supervisor state, not user content."""
    name, path = project
    login(client)
    (path / ".runtime").mkdir(exist_ok=True)
    (path / ".runtime" / "state.json").write_text("{}", encoding="utf-8")
    (path / "main.py").write_text("print(1)\n", encoding="utf-8")

    entries = client.get("/p/%s/api/files?path=" % name).get_json()["entries"]
    names = {e["name"] for e in entries}
    assert "main.py" in names
    assert ".runtime" not in names

def test_tab_count_matches_the_file_list(client, project):
    """The badge said 3 while the list said 2, because .runtime/state.json
    counted as project content: only the basename was checked."""
    name, path = project
    login(client)
    (path / ".runtime").mkdir(exist_ok=True)
    (path / ".runtime" / "state.json").write_text("{}", encoding="utf-8")
    (path / "main.py").write_text("print(1)\n", encoding="utf-8")
    (path / "README.md").write_text("# x\n", encoding="utf-8")

    html = client.get("/p/%s" % name).get_data(as_text=True)
    badge = re.search(r'data-tab="files"[^>]*>.*?tab-count">(\d+)<', html, re.S)
    assert badge, "no files tab badge in the page"
    assert int(badge.group(1)) == 2

    entries = client.get("/p/%s/api/files?path=" % name).get_json()["entries"]
    assert len(entries) == 2


def test_zip_export_skips_reserved_directories(client, project):
    import io as _io
    import zipfile

    name, path = project
    login(client)
    (path / ".runtime").mkdir(exist_ok=True)
    (path / ".runtime" / "state.json").write_text("{}", encoding="utf-8")
    (path / "main.py").write_text("print(1)\n", encoding="utf-8")

    resp = client.get("/p/%s/download" % name)
    assert resp.status_code == 200
    with zipfile.ZipFile(_io.BytesIO(resp.data)) as z:
        names = z.namelist()
    assert "main.py" in names
    assert not any(n.startswith(".runtime") for n in names), names

def test_reading_a_deleted_project_does_not_recreate_it(client):
    """project_path() used to mkdir on every call, so a deleted project came
    back as an empty directory the moment anything looked at it."""
    import shutil

    name = "ghostread"
    path = app_module.PROJECTS / name
    shutil.rmtree(path, ignore_errors=True)
    login(client)
    try:
        assert client.get("/p/%s" % name).status_code == 404
        assert client.get("/p/%s/files" % name).status_code in (404, 302)
        assert client.get("/p/%s/logs" % name).status_code in (404, 302)
        assert client.get("/p/%s/env" % name).status_code in (404, 302)
        assert not path.exists(), "a read recreated the project directory"
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_creating_a_project_still_works(client):
    """The create path must keep creating."""
    import shutil
    import time

    name = "mk%d" % (int(time.time() * 1000) % 100000)
    path = app_module.PROJECTS / name
    shutil.rmtree(path, ignore_errors=True)
    try:
        login(client)
        token = _token(client.get("/").get_data(as_text=True))
        resp = client.post("/api/projects",
                           data={"name": name, "template": "", "csrf_token": token})
        assert resp.status_code == 302
        assert path.is_dir()
    finally:
        shutil.rmtree(path, ignore_errors=True)
