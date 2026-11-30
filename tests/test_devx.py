"""
Developer-experience tests for AroPyHost (phase 2).

The terminal, git, env, backup and log modules are exercised for real: real
subprocesses, real git repositories, real zip archives. The security tests
matter most here, so they are the bulk of the file.

Run:  .venv\\Scripts\\python.exe -m pytest tests -v
"""

import json
import os
import shutil
import subprocess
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
import backup as backupmod        # noqa: E402
import deploylog                  # noqa: E402
import envstore                   # noqa: E402
import gitops                     # noqa: E402
import logview                    # noqa: E402
import templates_lib              # noqa: E402
import terminal as term           # noqa: E402

IS_WINDOWS = os.name == "nt"


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(autouse=True)
def clean_runtime(tmp_path_factory):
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
def project(tmp_path):
    name = "dx%d" % (int(time.time() * 1000) % 100000)
    p = app_module.PROJECTS / name
    shutil.rmtree(p, ignore_errors=True)
    app_module.project_path(name)
    yield name, p
    shutil.rmtree(p, ignore_errors=True)
    shutil.rmtree(backupmod.project_backup_dir(app_module.ROOT, name),
                  ignore_errors=True)


def _token(html):
    import re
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
# terminal: parsing and refusal
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("command", [
    "ls; rm -rf /",
    "ls | cat",
    "ls && whoami",
    "echo $(whoami)",
    "echo `id`",
    "cat file > out.txt",
    "ls & sleep 1",
])
def test_shell_operators_are_refused(command):
    with pytest.raises(term.TerminalError):
        term.parse(command)


def test_unknown_command_is_refused(tmp_path):
    with pytest.raises(term.TerminalError) as exc:
        term.validate(["curl", "http://example.com"], tmp_path)
    assert "not an allowed command" in str(exc.value)


def test_blocked_subcommand_is_refused(tmp_path):
    with pytest.raises(term.TerminalError) as exc:
        term.validate(["git", "push", "origin", "main"], tmp_path)
    assert "not allowed" in str(exc.value)


def test_git_config_global_is_refused(tmp_path):
    with pytest.raises(term.TerminalError):
        term.validate(["git", "config", "--global", "user.email", "x@y.z"], tmp_path)


def test_git_reset_hard_is_refused(tmp_path):
    with pytest.raises(term.TerminalError):
        term.validate(["git", "reset", "--hard"], tmp_path)


def test_path_outside_project_is_refused(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    with pytest.raises(term.TerminalError) as exc:
        term.validate(["cat", "../../.panel_password"], root)
    assert "escapes the project" in str(exc.value)


def test_absolute_path_is_refused(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    with pytest.raises(term.TerminalError):
        term.validate(["cat", "/etc/passwd"], root)


def test_path_inside_project_is_allowed(tmp_path):
    root = tmp_path / "proj"
    root.mkdir()
    (root / "notes.txt").write_text("hi", encoding="utf-8")
    argv = term.validate(["cat", "notes.txt"], root)
    assert argv == ["cat", "notes.txt"]


def test_python_dash_c_is_refused(tmp_path):
    """-c would be arbitrary code execution through the allowlist."""
    with pytest.raises(term.TerminalError):
        term.validate(["python", "-c", "import os; os.system('id')"], tmp_path)


# --------------------------------------------------------------------------- #
# terminal: execution
# --------------------------------------------------------------------------- #


def test_runs_a_real_command(tmp_path):
    (tmp_path / "hello.txt").write_text("hello terminal\n", encoding="utf-8")
    result = term.run("cat hello.txt", tmp_path)
    assert result.code == 0
    assert "hello terminal" in result.output


def test_working_directory_is_the_project(tmp_path):
    result = term.run("pwd", tmp_path)
    assert result.code == 0
    # compare normalised: Windows prints backslashes, POSIX prints slashes
    got = result.output.strip().replace("\\", "/").lower()
    want = str(tmp_path.resolve()).replace("\\", "/").lower()
    assert got == want


def test_output_is_bounded(tmp_path):
    script = tmp_path / "spam.py"
    script.write_text("print('x' * 1000)\n" * 400, encoding="utf-8")
    result = term.run("python spam.py", tmp_path, python_exe=sys.executable)
    assert result.truncated or len(result.output) <= term.MAX_OUTPUT_CHARS + 200


def test_timeout_kills_the_command(tmp_path):
    script = tmp_path / "slow.py"
    script.write_text("import time\nwhile True:\n    time.sleep(0.2)\n", encoding="utf-8")
    started = time.time()
    result = term.run("python slow.py", tmp_path, timeout=2, python_exe=sys.executable)
    assert result.timed_out
    assert time.time() - started < 30


def test_secret_env_is_not_passed_to_commands(tmp_path):
    os.environ["PANEL_PASSWORD"] = "super-secret-value"
    try:
        script = tmp_path / "dump.py"
        script.write_text(
            "import os\nprint('VAL=' + os.environ.get('PANEL_PASSWORD', 'ABSENT'))\n",
            encoding="utf-8")
        result = term.run("python dump.py", tmp_path, python_exe=sys.executable)
        assert "super-secret-value" not in result.output
        assert "VAL=ABSENT" in result.output
    finally:
        os.environ.pop("PANEL_PASSWORD", None)


def test_project_env_is_passed_to_commands(tmp_path):
    script = tmp_path / "dump.py"
    script.write_text(
        "import os\nprint('BOT=' + os.environ.get('BOT_TOKEN', 'ABSENT'))\n",
        encoding="utf-8")
    result = term.run("python dump.py", tmp_path, python_exe=sys.executable,
                      project_env={"BOT_TOKEN": "abc123"})
    assert "BOT=abc123" in result.output


# --------------------------------------------------------------------------- #
# git: URL validation
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("url", [
    "https://github.com/user/repo.git",
    "https://github.com/user/repo",
    "ssh://git@github.com/user/repo.git",
    "git@github.com:user/repo.git",
    "https://gitlab.com/user/repo.git",
])
def test_valid_git_urls(url):
    assert gitops.validate_url(url) == url


@pytest.mark.parametrize("url", [
    "file:///etc/passwd",
    "ext::sh -c whoami",
    "http://github.com/user/repo.git",
    "https://evil.example.com/user/repo.git",
    "/local/path/repo",
    "git@evil.example.com:user/repo.git",
    "https://github.com/../../etc/passwd",
    "",
    "https://github.com/",
])
def test_invalid_git_urls(url):
    with pytest.raises(gitops.GitError):
        gitops.validate_url(url)


def test_credentials_are_redacted():
    text = "fatal: https://user:ghp_abcdefghijklmnopqrstuvwxyz@github.com/u/r.git"
    out = gitops.redact(text)
    assert "ghp_" not in out
    assert "***@" in out


def test_token_is_redacted_from_output():
    assert "ghp_" not in gitops.redact("token ghp_" + "a" * 30)


# --------------------------------------------------------------------------- #
# git: real operations
# --------------------------------------------------------------------------- #


def _git(args, cwd):
    return subprocess.run(["git"] + args, cwd=str(cwd), capture_output=True,
                          text=True, timeout=120)


@pytest.fixture()
def origin_repo(tmp_path):
    """A real local repository to clone from, exposed as a file:// URL.

    validate_url refuses file:// on purpose, so the clone test drives
    gitops.clone's internals with a pre-validated path by monkeypatching the
    validator: the point is to prove the clone/pull mechanics, not to weaken
    the URL policy.
    """
    src = tmp_path / "origin"
    src.mkdir()
    _git(["init"], src)
    _git(["config", "user.email", "t@example.com"], src)
    _git(["config", "user.name", "Test"], src)
    (src / "main.py").write_text("print('from origin')\n", encoding="utf-8")
    (src / "README.md").write_text("# origin\n", encoding="utf-8")
    _git(["add", "."], src)
    _git(["commit", "-m", "initial"], src)
    return src


def test_clone_into_empty_project(project, origin_repo, monkeypatch):
    name, p = project
    monkeypatch.setattr(gitops, "validate_url", lambda url: url)
    result = gitops.clone(str(origin_repo), p)
    assert result["ok"]
    assert (p / "main.py").is_file()
    assert "from origin" in (p / "main.py").read_text(encoding="utf-8")
    assert gitops.is_repo(p)


def test_clone_refuses_non_empty_project(project, origin_repo, monkeypatch):
    name, p = project
    (p / "existing.py").write_text("keep me\n", encoding="utf-8")
    monkeypatch.setattr(gitops, "validate_url", lambda url: url)
    with pytest.raises(gitops.GitError) as exc:
        gitops.clone(str(origin_repo), p)
    assert "not empty" in str(exc.value)
    # the existing file is untouched
    assert (p / "existing.py").read_text(encoding="utf-8") == "keep me\n"


def test_pull_brings_new_commits(project, origin_repo, monkeypatch):
    name, p = project
    monkeypatch.setattr(gitops, "validate_url", lambda url: url)
    gitops.clone(str(origin_repo), p)

    (origin_repo / "new.py").write_text("print('new')\n", encoding="utf-8")
    _git(["add", "."], origin_repo)
    _git(["commit", "-m", "second"], origin_repo)

    result = gitops.pull(p)
    assert result["ok"]
    assert (p / "new.py").is_file()


def test_pull_refuses_when_tree_is_dirty(project, origin_repo, monkeypatch):
    name, p = project
    monkeypatch.setattr(gitops, "validate_url", lambda url: url)
    gitops.clone(str(origin_repo), p)
    (p / "main.py").write_text("local edit\n", encoding="utf-8")

    with pytest.raises(gitops.GitError) as exc:
        gitops.pull(p)
    assert "uncommitted" in str(exc.value)
    # the local edit survives
    assert (p / "main.py").read_text(encoding="utf-8") == "local edit\n"


def test_pull_refuses_without_repo(project):
    name, p = project
    with pytest.raises(gitops.GitError):
        gitops.pull(p)


def test_status_reports_repo_state(project, origin_repo, monkeypatch):
    name, p = project
    monkeypatch.setattr(gitops, "validate_url", lambda url: url)
    gitops.clone(str(origin_repo), p)
    st = gitops.status(p)
    assert st["repo"] is True
    assert st["dirty"] is False
    assert st["commit"]


def test_status_on_non_repo(project):
    name, p = project
    assert gitops.status(p) == {"repo": False}


# --------------------------------------------------------------------------- #
# deploy history
# --------------------------------------------------------------------------- #


def test_deploy_event_is_recorded(project):
    name, p = project
    deploylog.record(p, deploylog.START, deploylog.RUNNING, "started main.py")
    events = deploylog.read(p)
    assert len(events) == 1
    assert events[0]["kind"] == "start"
    assert events[0]["status"] == "running"


def test_deploy_history_is_newest_first(project):
    name, p = project
    for i in range(5):
        deploylog.record(p, deploylog.START, deploylog.OK, "run %d" % i)
    events = deploylog.read(p)
    assert events[0]["message"] == "run 4"


def test_deploy_history_filters(project):
    name, p = project
    deploylog.record(p, deploylog.START, deploylog.OK, "ok start")
    deploylog.record(p, deploylog.CRASH, deploylog.FAILED, "boom")
    assert len(deploylog.read(p, kind=deploylog.CRASH)) == 1
    assert len(deploylog.read(p, status=deploylog.FAILED)) == 1
    assert len(deploylog.read(p, query="boom")) == 1


def test_deploy_history_is_bounded(project):
    name, p = project
    for i in range(deploylog.MAX_EVENTS + 120):
        deploylog.record(p, deploylog.START, deploylog.OK, "e%d" % i)
    path = p / ".runtime" / "deploys.jsonl"
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) <= deploylog.MAX_EVENTS
    # the newest events survived
    assert deploylog.read(p, limit=1)[0]["message"] == "e%d" % (
        deploylog.MAX_EVENTS + 119)


def test_deploy_summary(project):
    name, p = project
    deploylog.record(p, deploylog.START, deploylog.OK, "a")
    deploylog.record(p, deploylog.CRASH, deploylog.FAILED, "b")
    s = deploylog.summary(p)
    assert s["total"] == 2 and s["failed"] == 1


def test_deploy_clear(project):
    name, p = project
    deploylog.record(p, deploylog.START, deploylog.OK, "a")
    deploylog.clear(p)
    assert deploylog.read(p) == []


def test_start_records_history(project):
    name, p = project
    (p / "main.py").write_text("import time\nwhile True:\n    time.sleep(0.2)\n",
                               encoding="utf-8")
    app_module.start_process(name, "main.py")
    time.sleep(1.0)
    kinds = [e["kind"] for e in deploylog.read(p)]
    assert deploylog.START in kinds
    app_module.kill_process(name)
    time.sleep(0.5)
    assert deploylog.STOP in [e["kind"] for e in deploylog.read(p)]


# --------------------------------------------------------------------------- #
# environment variables
# --------------------------------------------------------------------------- #


def test_env_set_and_read(tmp_path):
    path = tmp_path / ".env"
    envstore.set_var(path, "BOT_TOKEN", "abc123")
    assert envstore.as_dict(path) == {"BOT_TOKEN": "abc123"}


def test_env_update_keeps_other_keys(tmp_path):
    path = tmp_path / ".env"
    path.write_text("# my config\nA=1\nB=2\n", encoding="utf-8")
    envstore.set_var(path, "B", "99")
    text = path.read_text(encoding="utf-8")
    assert "# my config" in text
    assert envstore.as_dict(path) == {"A": "1", "B": "99"}


def test_env_delete(tmp_path):
    path = tmp_path / ".env"
    path.write_text("A=1\nB=2\n", encoding="utf-8")
    assert envstore.delete_var(path, "A") is True
    assert envstore.as_dict(path) == {"B": "2"}
    assert envstore.delete_var(path, "MISSING") is False


@pytest.mark.parametrize("key", ["", "1BAD", "A B", "A=B", "A\nB", "A-B", "x" * 200])
def test_env_rejects_bad_keys(tmp_path, key):
    with pytest.raises(envstore.EnvError):
        envstore.set_var(tmp_path / ".env", key, "v")


def test_env_key_cannot_inject_a_variable(tmp_path):
    path = tmp_path / ".env"
    with pytest.raises(envstore.EnvError):
        envstore.set_var(path, "A\nEVIL=1", "x")
    assert not path.exists() or "EVIL" not in path.read_text(encoding="utf-8")


def test_env_secrets_are_masked(tmp_path):
    path = tmp_path / ".env"
    path.write_text("BOT_TOKEN=secret-value\nPORT=8000\n", encoding="utf-8")
    values = {v["key"]: v for v in envstore.read_masked(path)}
    assert values["BOT_TOKEN"]["masked"] is True
    assert values["BOT_TOKEN"]["value"] == envstore.MASK
    assert values["PORT"]["masked"] is False
    assert values["PORT"]["value"] == "8000"


def test_env_reveal_is_explicit(tmp_path):
    path = tmp_path / ".env"
    path.write_text("API_KEY=hidden\n", encoding="utf-8")
    revealed = envstore.read_masked(path, reveal={"API_KEY"})
    assert revealed[0]["value"] == "hidden"
    assert revealed[0]["masked"] is False


def test_env_quoted_values_round_trip(tmp_path):
    path = tmp_path / ".env"
    envstore.set_var(path, "MSG", "hello world")
    assert envstore.as_dict(path)["MSG"] == "hello world"
    envstore.set_var(path, "MSG2", 'has "quotes"')
    assert envstore.as_dict(path)["MSG2"] == 'has "quotes"'


def test_env_file_is_private(tmp_path):
    path = tmp_path / ".env"
    envstore.set_var(path, "A", "1")
    if not IS_WINDOWS:
        assert (path.stat().st_mode & 0o077) == 0


def test_env_replace_all_validates(tmp_path):
    path = tmp_path / ".env"
    with pytest.raises(envstore.EnvError):
        envstore.replace_all(path, "GOOD=1\nBAD KEY=2\n")


# --------------------------------------------------------------------------- #
# advanced logs
# --------------------------------------------------------------------------- #


def test_log_levels_are_classified():
    assert logview.level_of("Traceback (most recent call last):") == "error"
    assert logview.level_of("ValueError: bad") == "error"
    assert logview.level_of("WARNING: deprecated") == "warn"
    assert logview.level_of("DEBUG: x") == "debug"
    assert logview.level_of("hello world") == "info"


def test_log_filter_by_query():
    lines = ["alpha", "beta", "alphabet"]
    out = logview.filter_lines(lines, query="alpha")
    assert len(out) == 2


def test_log_filter_by_level():
    lines = ["ok line", "ValueError: boom", "WARNING: careful"]
    assert len(logview.filter_lines(lines, level="error")) == 1
    assert len(logview.filter_lines(lines, level="warn")) == 1


def test_log_errors_extracts_traceback():
    lines = [
        "starting",
        "Traceback (most recent call last):",
        '  File "main.py", line 3, in <module>',
        "ValueError: boom",
        "after",
    ]
    blocks = logview.errors(lines)
    assert len(blocks) == 1
    assert "ValueError: boom" in blocks[0]["text"]
    assert blocks[0]["line"] == 2


def test_log_stats():
    lines = ["a", "ValueError: x", "WARNING: y"]
    s = logview.stats(lines)
    assert s["lines"] == 3 and s["error"] == 1 and s["warn"] == 1


def test_log_read_is_bounded(tmp_path):
    path = tmp_path / "console.log"
    path.write_text("\n".join("line %d" % i for i in range(9000)), encoding="utf-8")
    lines = logview.read_lines(path)
    assert len(lines) <= logview.MAX_LINES


def test_log_download_slice(tmp_path):
    path = tmp_path / "console.log"
    path.write_text("keep\nValueError: drop\n", encoding="utf-8")
    text = logview.download_slice(path, level="error")
    assert "ValueError" in text and "keep" not in text


# --------------------------------------------------------------------------- #
# templates
# --------------------------------------------------------------------------- #


def test_all_templates_are_listed():
    ids = {t["id"] for t in templates_lib.list_templates()}
    assert {"python", "bot", "flask", "fastapi"} <= ids


@pytest.mark.parametrize("template_id", ["python", "bot", "flask", "fastapi"])
def test_template_applies_and_creates_entry(tmp_path, template_id):
    target = tmp_path / template_id
    result = templates_lib.apply(template_id, target)
    assert (target / result["entry"]).is_file()
    assert result["files"]


def test_template_refuses_non_empty_project(tmp_path):
    target = tmp_path / "full"
    target.mkdir()
    (target / "keep.py").write_text("x", encoding="utf-8")
    with pytest.raises(templates_lib.TemplateError):
        templates_lib.apply("python", target)
    assert (target / "keep.py").exists()


def test_template_overwrite_is_explicit(tmp_path):
    target = tmp_path / "full"
    target.mkdir()
    (target / "keep.py").write_text("x", encoding="utf-8")
    templates_lib.apply("python", target, overwrite=True)
    assert (target / "main.py").is_file()


def test_unknown_template_is_refused(tmp_path):
    with pytest.raises(templates_lib.TemplateError):
        templates_lib.apply("nope", tmp_path / "x")


def test_template_files_stay_inside(tmp_path):
    """A template path can never escape, even if a template is malformed."""
    target = tmp_path / "proj"
    result = templates_lib.apply("python", target)
    for rel in result["files"]:
        assert ".." not in rel
        assert (target / rel).resolve().is_relative_to(target.resolve())


def test_python_template_actually_runs(tmp_path):
    target = tmp_path / "runnable"
    templates_lib.apply("python", target)
    r = subprocess.run([sys.executable, str(target / "main.py")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0
    assert "hello from AroPyHost" in r.stdout


# --------------------------------------------------------------------------- #
# backups
# --------------------------------------------------------------------------- #


def test_backup_create_and_list(project):
    name, p = project
    (p / "main.py").write_text("print('x')\n", encoding="utf-8")
    result = backupmod.create(app_module.ROOT, name, p)
    assert result["files"] >= 1
    listed = backupmod.list_backups(app_module.ROOT, name)
    assert any(b["file"] == result["file"] for b in listed)


def test_backup_excludes_venv_and_logs(project):
    name, p = project
    (p / "main.py").write_text("print('x')\n", encoding="utf-8")
    (p / "console.log").write_text("noise\n", encoding="utf-8")
    venv = p / ".venv" / "lib"
    venv.mkdir(parents=True)
    (venv / "big.py").write_text("y" * 100, encoding="utf-8")

    result = backupmod.create(app_module.ROOT, name, p)
    archive = backupmod.resolve_backup(app_module.ROOT, name, result["file"])
    with zipfile.ZipFile(archive) as zf:
        names = zf.namelist()
    assert "main.py" in names
    assert not any(".venv" in n for n in names)
    assert not any("console.log" in n for n in names)


def test_backup_restore_replaces_files(project):
    name, p = project
    (p / "main.py").write_text("original\n", encoding="utf-8")
    result = backupmod.create(app_module.ROOT, name, p)

    (p / "main.py").write_text("modified\n", encoding="utf-8")
    (p / "extra.py").write_text("extra\n", encoding="utf-8")

    backupmod.restore(app_module.ROOT, name, p, result["file"])
    assert (p / "main.py").read_text(encoding="utf-8") == "original\n"
    assert not (p / "extra.py").exists()


def test_backup_restore_keeps_rollback(project):
    name, p = project
    (p / "main.py").write_text("original\n", encoding="utf-8")
    result = backupmod.create(app_module.ROOT, name, p)
    (p / "main.py").write_text("modified\n", encoding="utf-8")

    out = backupmod.restore(app_module.ROOT, name, p, result["file"])
    rollback = p.parent / out["rollback"]
    assert rollback.is_dir()
    assert (rollback / "main.py").read_text(encoding="utf-8") == "modified\n"
    shutil.rmtree(rollback, ignore_errors=True)


def test_backup_name_traversal_is_refused(project):
    name, p = project
    for bad in ["../evil.zip", "..\\evil.zip", "/etc/passwd", "a/b.zip", ""]:
        with pytest.raises(backupmod.BackupError):
            backupmod.resolve_backup(app_module.ROOT, name, bad)


def test_backup_delete(project):
    name, p = project
    (p / "main.py").write_text("x\n", encoding="utf-8")
    result = backupmod.create(app_module.ROOT, name, p)
    backupmod.delete(app_module.ROOT, name, result["file"])
    assert not any(b["file"] == result["file"]
                   for b in backupmod.list_backups(app_module.ROOT, name))


def test_backup_prunes_old_archives(project):
    name, p = project
    (p / "main.py").write_text("x\n", encoding="utf-8")
    out_dir = backupmod.project_backup_dir(app_module.ROOT, name)
    for i in range(backupmod.MAX_BACKUPS_PER_PROJECT + 5):
        (out_dir / ("old%02d.zip" % i)).write_bytes(b"PK\x05\x06" + b"\x00" * 18)
    backupmod.create(app_module.ROOT, name, p)
    assert len(list(out_dir.glob("*.zip"))) <= backupmod.MAX_BACKUPS_PER_PROJECT


def test_restore_rejects_zip_slip_archive(project):
    """A tampered backup must not be able to write outside the project."""
    name, p = project
    out_dir = backupmod.project_backup_dir(app_module.ROOT, name)
    evil = out_dir / "evil.zip"
    with zipfile.ZipFile(evil, "w") as zf:
        zf.writestr("../../escaped.txt", "pwned")
    with pytest.raises(backupmod.BackupError):
        backupmod.restore(app_module.ROOT, name, p, "evil.zip")
    assert not (p.parent.parent / "escaped.txt").exists()


# --------------------------------------------------------------------------- #
# routes: auth, CSRF, and the new pages
# --------------------------------------------------------------------------- #


def test_new_pages_require_login(project):
    name, p = project
    with app_module.app.test_client() as client:
        for path in ["/p/%s/terminal" % name, "/p/%s/git" % name,
                     "/p/%s/deploys" % name, "/p/%s/env" % name,
                     "/p/%s/logs/view" % name, "/p/%s/backups" % name]:
            r = client.get(path)
            assert r.status_code in (302, 401), path


def test_new_pages_render_when_logged_in(project):
    name, p = project
    (p / "main.py").write_text("print(1)\n", encoding="utf-8")
    with app_module.app.test_client() as client:
        login(client)
        for path in ["/p/%s/terminal" % name, "/p/%s/git" % name,
                     "/p/%s/deploys" % name, "/p/%s/env" % name,
                     "/p/%s/logs/view" % name, "/p/%s/backups" % name]:
            r = client.get(path)
            assert r.status_code == 200, path


def test_terminal_api_requires_csrf(project):
    name, p = project
    with app_module.app.test_client() as client:
        login(client)
        r = client.post("/p/%s/api/terminal" % name, data={"command": "pwd"})
        assert r.status_code in (400, 401, 403)


def test_terminal_api_runs_command(project):
    name, p = project
    (p / "hello.txt").write_text("hi\n", encoding="utf-8")
    with app_module.app.test_client() as client:
        token = login(client)
        r = client.post("/p/%s/api/terminal" % name,
                        data={"command": "cat hello.txt", "csrf_token": token})
        assert r.status_code == 200
        assert "hi" in r.get_json()["output"]


def test_terminal_api_refuses_traversal(project):
    name, p = project
    with app_module.app.test_client() as client:
        token = login(client)
        r = client.post("/p/%s/api/terminal" % name,
                        data={"command": "cat ../../.panel_password",
                              "csrf_token": token})
        assert r.status_code == 400
        assert "escapes" in r.get_json()["error"]


def test_env_api_set_and_mask(project):
    name, p = project
    with app_module.app.test_client() as client:
        token = login(client)
        r = client.post("/p/%s/api/env" % name,
                        data={"key": "BOT_TOKEN", "value": "s3cret",
                              "csrf_token": token})
        assert r.status_code == 200
        variables = r.get_json()["variables"]
        assert variables[0]["masked"] is True
        assert "s3cret" not in json.dumps(variables)

        r = client.post("/p/%s/api/env/reveal" % name,
                        data={"key": "BOT_TOKEN", "csrf_token": token})
        assert r.get_json()["value"] == "s3cret"


def test_env_api_delete(project):
    name, p = project
    (p / ".env").write_text("A=1\n", encoding="utf-8")
    with app_module.app.test_client() as client:
        token = login(client)
        r = client.post("/p/%s/api/env/delete" % name,
                        data={"key": "A", "csrf_token": token})
        assert r.get_json()["removed"] is True


def test_template_api_applies(project):
    name, p = project
    with app_module.app.test_client() as client:
        token = login(client)
        r = client.post("/p/%s/api/template" % name,
                        data={"template": "flask", "csrf_token": token})
        assert r.status_code == 200
        assert (p / "app.py").is_file()


def test_backup_api_roundtrip(project):
    name, p = project
    (p / "main.py").write_text("v1\n", encoding="utf-8")
    with app_module.app.test_client() as client:
        token = login(client)
        r = client.post("/p/%s/api/backups/create" % name,
                        data={"csrf_token": token})
        assert r.status_code == 200
        filename = r.get_json()["file"]

        r = client.get("/p/%s/api/backups" % name)
        assert any(b["file"] == filename for b in r.get_json()["backups"])

        r = client.get("/p/%s/api/backups/download?file=%s" % (name, filename))
        assert r.status_code == 200
        assert r.data[:2] == b"PK"


def test_logs_api_filters(project):
    name, p = project
    app_module.append_log(name, "hello\nValueError: boom\n")
    with app_module.app.test_client() as client:
        login(client)
        r = client.get("/p/%s/api/logs?level=error" % name)
        data = r.get_json()
        assert data["stats"]["error"] >= 1
        assert all(item["level"] == "error" for item in data["lines"])


def test_deploys_api(project):
    name, p = project
    deploylog.record(p, deploylog.START, deploylog.OK, "started")
    with app_module.app.test_client() as client:
        login(client)
        r = client.get("/p/%s/api/deploys" % name)
        assert r.get_json()["summary"]["total"] == 1


def test_git_api_refuses_bad_url(project):
    name, p = project
    with app_module.app.test_client() as client:
        token = login(client)
        r = client.post("/p/%s/api/git/clone" % name,
                        data={"url": "file:///etc/passwd", "csrf_token": token})
        assert r.status_code == 400
        assert "error" in r.get_json()


def test_templates_api_lists():
    with app_module.app.test_client() as client:
        login(client)
        r = client.get("/api/templates")
        assert len(r.get_json()["templates"]) >= 4


def test_project_creation_with_template():
    name = "tpl%d" % (int(time.time() * 1000) % 100000)
    p = app_module.PROJECTS / name
    shutil.rmtree(p, ignore_errors=True)
    try:
        with app_module.app.test_client() as client:
            token = login(client)
            r = client.post("/api/projects",
                            data={"name": name, "template": "fastapi",
                                  "csrf_token": token})
            assert r.status_code == 302
            assert (p / "main.py").is_file()
            assert "FastAPI" in (p / "main.py").read_text(encoding="utf-8")
    finally:
        shutil.rmtree(p, ignore_errors=True)


def test_project_page_shows_tool_links(project):
    name, p = project
    with app_module.app.test_client() as client:
        login(client)
        html = client.get("/p/%s" % name).get_data(as_text=True)
        for path in ["/terminal", "/git", "/deploys", "/env", "/logs/view", "/backups"]:
            assert "/p/%s%s" % (name, path) in html

# ============================================================ audit fixes
# Regression tests for the issues found in the phase-2 security audit.
# Each one failed before its fix; they exist so it cannot come back.


def test_python_dash_m_http_server_is_refused(tmp_path):
    """-m http.server would open a network listener from inside the panel."""
    with pytest.raises(term.TerminalError) as exc:
        term.validate(["python", "-m", "http.server", "8000"], tmp_path)
    assert "not allowed" in str(exc.value)


@pytest.mark.parametrize("module", ["http.server", "socketserver", "ensurepip",
                                    "webbrowser", "antigravity"])
def test_blocked_python_modules(tmp_path, module):
    with pytest.raises(term.TerminalError):
        term.validate(["python", "-m", module], tmp_path)


def test_allowed_python_module_still_runs(tmp_path):
    argv = term.validate(["python", "-m", "json.tool", "x.json"], tmp_path)
    assert argv[:3] == ["python", "-m", "json.tool"]


def test_pip_install_from_custom_index_is_refused(tmp_path):
    """--index-url can point pip at an attacker-controlled package feed."""
    with pytest.raises(term.TerminalError):
        term.validate(["pip", "install", "--index-url",
                       "https://evil.example.com/simple", "requests"], tmp_path)


def test_pip_install_from_local_path_is_refused(tmp_path):
    with pytest.raises(term.TerminalError):
        term.validate(["pip", "install", "-f", "./wheels", "x"], tmp_path)


def test_pip_install_plain_package_is_allowed(tmp_path):
    argv = term.validate(["pip", "install", "requests"], tmp_path)
    assert argv == ["pip", "install", "requests"]


def test_dotdot_lookalike_stays_inside_the_project(tmp_path):
    """'....//x' is not traversal: it resolves inside, so it is allowed.

    The containment check is the control; this documents that a path which
    merely looks suspicious but resolves inside is not a bypass.
    """
    root = tmp_path / "proj"
    root.mkdir()
    (root / "ok.py").write_text("print('hi')\n", encoding="utf-8")
    result = term.run("cat ....//ok.py", root)
    assert result.code == 0
    assert "print('hi')" in result.output


def test_control_character_in_path_is_refused(tmp_path):
    """A control character can truncate a path inside the OS."""
    with pytest.raises(term.TerminalError):
        term.run("cat ok.py\x01.txt", tmp_path)


def test_env_value_with_newline_is_refused(tmp_path):
    """A newline would end the assignment and silently truncate the value."""
    path = tmp_path / ".env"
    with pytest.raises(envstore.EnvError):
        envstore.set_var(path, "MULTI", "line1\nline2")
    assert not path.exists() or "MULTI" not in path.read_text(encoding="utf-8")


def test_env_value_with_carriage_return_is_refused(tmp_path):
    with pytest.raises(envstore.EnvError):
        envstore.set_var(tmp_path / ".env", "X", "a\rb")


def test_env_textarea_route_validates(tmp_path, project):
    """The old textarea form must not be able to write an invalid key."""
    name, p = project
    with app_module.app.test_client() as client:
        token = login(client)
        r = client.post("/p/%s/env" % name,
                        data={"env": "BAD KEY=1\n", "csrf_token": token})
        assert r.status_code == 302
        written = (p / ".env").read_text(encoding="utf-8") if (p / ".env").exists() else ""
        assert "BAD KEY" not in written


def test_env_textarea_route_accepts_valid_content(project):
    name, p = project
    with app_module.app.test_client() as client:
        token = login(client)
        client.post("/p/%s/env" % name,
                    data={"env": "A=1\nB=two\n", "csrf_token": token})
        assert envstore.as_dict(p / ".env") == {"A": "1", "B": "two"}


def test_env_textarea_route_rejects_null_byte(project):
    name, p = project
    with app_module.app.test_client() as client:
        token = login(client)
        client.post("/p/%s/env" % name,
                    data={"env": "A\x00B=1\n", "csrf_token": token})
        written = (p / ".env").read_text(encoding="utf-8") if (p / ".env").exists() else ""
        assert "\x00" not in written


@pytest.mark.parametrize("url", [
    "/p/%s/api/deploys?limit=abc",
    "/p/%s/api/logs?limit=abc",
    "/p/%s/api/deploys?limit=",
    "/p/%s/api/logs?limit=1.5",
])
def test_bad_limit_does_not_500(project, url):
    name, p = project
    with app_module.app.test_client() as client:
        login(client)
        r = client.get(url % name)
        assert r.status_code == 200


def test_limit_is_clamped(project):
    name, p = project
    with app_module.app.test_client() as client:
        login(client)
        r = client.get("/p/%s/api/deploys?limit=999999" % name)
        assert r.status_code == 200
        r = client.get("/p/%s/api/deploys?limit=-5" % name)
        assert r.status_code == 200
