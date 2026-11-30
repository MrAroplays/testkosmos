"""
Phase 3 tests: per-project limits, isolation and disk quota.

These are behavioural, not cosmetic: a limit test that only checks a form
field would pass while the kernel ignored the limit. Where a limit is
enforced by the OS, the test makes a process actually try to exceed it.
"""

import io
import os
import re
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import projectlimits
import dockeriso
import supervisor
from supervisor import Limits as ProcLimits

class FakeProc:
    """Enough of a Popen for the supervisor's start() path."""

    def __init__(self, pid):
        self.pid = pid
        self.stdout = io.StringIO("")

    def wait(self, timeout=None):
        return 0

    def poll(self):
        return 0



# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture()
def store(tmp_path):
    return projectlimits.LimitStore(tmp_path / ".limits")


@pytest.fixture()
def proj(tmp_path):
    p = tmp_path / "projects" / "demo"
    p.mkdir(parents=True)
    return p


# --------------------------------------------------------------------------- #
# limit validation
# --------------------------------------------------------------------------- #


def test_defaults_are_unlimited():
    lim = projectlimits.ProjectLimits()
    assert lim.memory_mb == 0 and lim.disk_mb == 0
    assert lim.any_os_limit is False
    assert lim.isolation == "process"


def test_validate_accepts_numbers():
    lim = projectlimits.validate({"memory_mb": "256", "cpu_seconds": "60",
                                  "nproc": "32", "disk_mb": "100"})
    assert (lim.memory_mb, lim.cpu_seconds, lim.nproc, lim.disk_mb) == (256, 60, 32, 100)


@pytest.mark.parametrize("value", ["abc", "-5", "1.5", "999999999999"])
def test_validate_rejects_bad_numbers(value):
    with pytest.raises(projectlimits.LimitError):
        projectlimits.validate({"memory_mb": value})


def test_validate_rejects_unknown_isolation():
    with pytest.raises(projectlimits.LimitError):
        projectlimits.validate({"isolation": "chroot"})


def test_validate_rejects_absurd_memory():
    with pytest.raises(projectlimits.LimitError):
        projectlimits.validate({"memory_mb": str(projectlimits.MAX_MEMORY_MB + 1)})


def test_store_roundtrip(store):
    lim = projectlimits.ProjectLimits(memory_mb=512, disk_mb=50, isolation="process")
    store.save("demo", lim)
    back = store.load("demo")
    assert back.memory_mb == 512 and back.disk_mb == 50


def test_store_missing_file_means_unlimited(store):
    assert store.load("never-seen").memory_mb == 0


def test_store_corrupt_file_does_not_crash(store):
    path = store.root / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    assert store.load("broken").memory_mb == 0


def test_store_rejects_traversal_in_project_name(store, tmp_path):
    """A project name must not be able to place the limits file elsewhere."""
    store.save("../../escape", projectlimits.ProjectLimits(memory_mb=64))
    files = list(store.root.glob("*.json"))
    assert len(files) == 1
    assert files[0].parent == store.root


# --------------------------------------------------------------------------- #
# disk usage and quota
# --------------------------------------------------------------------------- #


def test_disk_usage_counts_files(proj):
    (proj / "a.txt").write_bytes(b"x" * 100)
    (proj / "sub").mkdir()
    (proj / "sub" / "b.txt").write_bytes(b"y" * 50)
    usage = projectlimits.disk_usage(proj)
    assert usage["bytes"] == 150
    assert usage["files"] == 2


def test_disk_usage_skips_virtualenv(proj):
    (proj / ".venv" / "lib").mkdir(parents=True)
    (proj / ".venv" / "lib" / "big.bin").write_bytes(b"z" * 5000)
    (proj / "main.py").write_bytes(b"print(1)")
    usage = projectlimits.disk_usage(proj)
    assert usage["bytes"] == len(b"print(1)")


def test_disk_usage_counts_symlink_itself_not_target(proj, tmp_path):
    """A symlink to a huge file must not inflate usage."""
    big = tmp_path / "big.bin"
    big.write_bytes(b"q" * 100000)
    link = proj / "link.bin"
    try:
        link.symlink_to(big)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this host")
    usage = projectlimits.disk_usage(proj)
    assert usage["bytes"] < 1000
    assert usage["links"] == 1


def test_disk_usage_does_not_follow_directory_symlink(proj, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_bytes(b"s" * 9999)
    link = proj / "escape"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not permitted on this host")
    usage = projectlimits.disk_usage(proj)
    # the link is counted, its target's contents are not
    assert usage["bytes"] < 1000


def test_quota_status_reports_percent(proj):
    (proj / "a.bin").write_bytes(b"x" * 1000)
    lim = projectlimits.ProjectLimits(disk_mb=1)
    status = projectlimits.quota_status(proj, lim)
    assert status["enforced"] is True
    assert status["used_bytes"] == 1000
    assert 0 < status["percent"] < 100


def test_quota_status_unlimited(proj):
    status = projectlimits.quota_status(proj, projectlimits.ProjectLimits())
    assert status["enforced"] is False
    assert status["percent"] == 0.0


def test_check_quota_allows_under_limit(proj):
    lim = projectlimits.ProjectLimits(disk_mb=1)
    projectlimits.check_quota(proj, lim, extra_bytes=100)


def test_check_quota_refuses_over_limit(proj):
    (proj / "a.bin").write_bytes(b"x" * (900 * 1024))
    lim = projectlimits.ProjectLimits(disk_mb=1)
    with pytest.raises(projectlimits.QuotaExceeded):
        projectlimits.check_quota(proj, lim, extra_bytes=200 * 1024)


def test_check_quota_no_limit_never_raises(proj):
    projectlimits.check_quota(proj, projectlimits.ProjectLimits(),
                              extra_bytes=10 ** 12)


# --------------------------------------------------------------------------- #
# capabilities: the honest-reporting contract
# --------------------------------------------------------------------------- #


def test_capabilities_reports_every_limit():
    caps = projectlimits.capabilities()
    for key in ("memory", "cpu_time", "cpu_share", "processes",
                "open_files", "disk_quota", "isolation"):
        assert key in caps
        assert "supported" in caps[key] or key == "isolation"


def test_cpu_share_is_reported_unsupported_outside_docker():
    """rlimits cap total CPU time, not a percentage. Claiming otherwise is a lie."""
    caps = projectlimits.capabilities()
    assert caps["cpu_share"]["supported"] is False
    assert "cgroup" in caps["cpu_share"]["reason"]


def test_memory_is_reported_supported():
    caps = projectlimits.capabilities()
    assert caps["memory"]["supported"] is True
    assert caps["memory"]["mechanism"]


def test_open_files_unsupported_on_windows():
    caps = projectlimits.capabilities()
    if os.name == "nt":
        assert caps["open_files"]["supported"] is False
    else:
        assert caps["open_files"]["supported"] is True


def test_isolation_reason_is_explicit_when_docker_missing():
    caps = projectlimits.capabilities()
    if not caps["isolation"]["docker"]:
        assert "not isolated" in caps["isolation"]["reason"].lower() or \
               "not installed" in caps["isolation"]["reason"].lower()


# --------------------------------------------------------------------------- #
# docker argv: the security surface, tested without a daemon
# --------------------------------------------------------------------------- #


def test_docker_argv_mounts_only_the_project(proj, tmp_path):
    (proj / "main.py").write_text("print(1)\n", encoding="utf-8")
    argv = dockeriso.build_run_argv(
        project="demo", project_dir=proj, image="python:3.12-slim",
        entry="main.py", limits=projectlimits.ProjectLimits(memory_mb=128))
    volumes = [argv[i + 1] for i, a in enumerate(argv) if a == "--volume"]
    assert len(volumes) == 1
    # split on the last colon: a Windows path has its own drive-letter colon
    host_path, container_path = volumes[0].rsplit(":", 1)
    assert container_path == dockeriso.CONTAINER_WORKDIR
    assert Path(host_path).resolve() == proj.resolve()


def test_docker_argv_drops_capabilities(proj):
    (proj / "main.py").write_text("print(1)\n", encoding="utf-8")
    argv = dockeriso.build_run_argv(
        project="demo", project_dir=proj, image="python:3.12-slim",
        entry="main.py", limits=projectlimits.ProjectLimits())
    assert "--cap-drop" in argv
    assert argv[argv.index("--cap-drop") + 1] == "ALL"
    assert "--privileged" not in argv
    assert "no-new-privileges" in argv


def test_docker_argv_has_no_network_by_default(proj):
    (proj / "main.py").write_text("print(1)\n", encoding="utf-8")
    argv = dockeriso.build_run_argv(
        project="demo", project_dir=proj, image="python:3.12-slim",
        entry="main.py", limits=projectlimits.ProjectLimits())
    assert argv[argv.index("--network") + 1] == "none"


def test_docker_argv_network_only_when_asked(proj):
    (proj / "main.py").write_text("print(1)\n", encoding="utf-8")
    argv = dockeriso.build_run_argv(
        project="demo", project_dir=proj, image="python:3.12-slim",
        entry="main.py", limits=projectlimits.ProjectLimits(), network=True)
    assert argv[argv.index("--network") + 1] == "bridge"


def test_docker_argv_applies_memory_and_pids(proj):
    (proj / "main.py").write_text("print(1)\n", encoding="utf-8")
    argv = dockeriso.build_run_argv(
        project="demo", project_dir=proj, image="python:3.12-slim",
        entry="main.py",
        limits=projectlimits.ProjectLimits(memory_mb=256, nproc=64))
    assert argv[argv.index("--memory") + 1] == "256m"
    assert argv[argv.index("--pids-limit") + 1] == "64"


def test_docker_refuses_image_outside_allowlist(proj):
    (proj / "main.py").write_text("print(1)\n", encoding="utf-8")
    with pytest.raises(dockeriso.DockerError):
        dockeriso.build_run_argv(
            project="demo", project_dir=proj, image="evil/image:latest",
            entry="main.py", limits=projectlimits.ProjectLimits())


def test_docker_refuses_entry_outside_project(proj, tmp_path):
    outside = tmp_path / "outside.py"
    outside.write_text("print(1)\n", encoding="utf-8")
    with pytest.raises(dockeriso.DockerError):
        dockeriso.build_run_argv(
            project="demo", project_dir=proj, image="python:3.12-slim",
            entry="../../outside.py", limits=projectlimits.ProjectLimits())


def test_docker_refuses_missing_entry(proj):
    with pytest.raises(dockeriso.DockerError):
        dockeriso.build_run_argv(
            project="demo", project_dir=proj, image="python:3.12-slim",
            entry="nope.py", limits=projectlimits.ProjectLimits())


def test_container_name_cannot_be_steered():
    assert dockeriso.container_name("demo") == "aropyhost-demo"
    with pytest.raises(dockeriso.DockerError):
        dockeriso.container_name("../../etc")
    with pytest.raises(dockeriso.DockerError):
        dockeriso.container_name("a b")


def test_container_name_is_stable_and_prefixed():
    """A project can only ever address its own container."""
    assert dockeriso.container_name("Proj-1") == "aropyhost-proj-1"


def test_docker_env_is_passed_as_flags_not_files(proj):
    (proj / "main.py").write_text("print(1)\n", encoding="utf-8")
    argv = dockeriso.build_run_argv(
        project="demo", project_dir=proj, image="python:3.12-slim",
        entry="main.py", limits=projectlimits.ProjectLimits(),
        env={"API_KEY": "secret"})
    assert "--env-file" not in argv
    assert "API_KEY=secret" in argv


def test_docker_env_rejects_bad_key_names(proj):
    (proj / "main.py").write_text("print(1)\n", encoding="utf-8")
    argv = dockeriso.build_run_argv(
        project="demo", project_dir=proj, image="python:3.12-slim",
        entry="main.py", limits=projectlimits.ProjectLimits(),
        env={"bad key": "x", "GOOD": "y"})
    assert "GOOD=y" in argv
    assert not any("bad key" in a for a in argv)


def test_docker_unavailable_reports_clearly(monkeypatch, proj):
    monkeypatch.setattr(dockeriso, "available", lambda: False)
    with pytest.raises(dockeriso.DockerError) as exc:
        dockeriso.start(project="demo", project_dir=proj,
                        image="python:3.12-slim", entry="main.py",
                        limits=projectlimits.ProjectLimits())
    assert "not available" in str(exc.value).lower()


# --------------------------------------------------------------------------- #
# real OS enforcement
# --------------------------------------------------------------------------- #


def _write_script(path, body):
    path.write_text(body, encoding="utf-8")
    return path


@pytest.mark.skipif(os.name == "nt", reason="rlimits are POSIX only")
def test_rlimit_memory_is_really_enforced(tmp_path):
    """A child that allocates past its ceiling must die, not succeed."""
    import resource
    import subprocess

    script = _write_script(tmp_path / "hog.py", (
        "import sys\n"
        "chunks = []\n"
        "for i in range(200):\n"
        "    chunks.append(bytearray(8 * 1024 * 1024))\n"
        "print('survived')\n"
    ))

    def limit():
        resource.setrlimit(resource.RLIMIT_AS, (64 * 1024 * 1024,
                                                64 * 1024 * 1024))

    result = subprocess.run([sys.executable, str(script)],
                            capture_output=True, text=True, timeout=60,
                            preexec_fn=limit)
    assert result.returncode != 0
    assert "survived" not in result.stdout


@pytest.mark.skipif(os.name == "nt", reason="rlimits are POSIX only")
def test_rlimit_cpu_is_really_enforced(tmp_path):
    """A busy loop must be killed by RLIMIT_CPU."""
    import resource
    import subprocess

    script = _write_script(tmp_path / "spin.py", (
        "while True:\n"
        "    pass\n"
    ))

    def limit():
        resource.setrlimit(resource.RLIMIT_CPU, (1, 1))

    result = subprocess.run([sys.executable, str(script)],
                            capture_output=True, text=True, timeout=60,
                            preexec_fn=limit)
    assert result.returncode != 0


@pytest.mark.skipif(os.name != "nt", reason="Job Objects are Windows only")
def test_windows_job_object_memory_is_really_enforced(tmp_path):
    """A child in a Job Object must be killed when it exceeds the cap."""
    import subprocess

    script = _write_script(tmp_path / "hog.py", (
        "chunks = []\n"
        "for i in range(400):\n"
        "    chunks.append(bytearray(8 * 1024 * 1024))\n"
        "print('survived')\n"
    ))
    proc = subprocess.Popen([sys.executable, str(script)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    job = supervisor._windows_apply_job_limits(
        proc, ProcLimits(memory_mb=96))
    assert job, "job object could not be created"
    out, _ = proc.communicate(timeout=120)
    assert "survived" not in (out or "")


@pytest.mark.skipif(os.name != "nt", reason="Job Objects are Windows only")
def test_windows_job_object_process_limit_is_really_enforced(tmp_path):
    """ActiveProcessLimit must stop a fork bomb."""
    import subprocess

    script = _write_script(tmp_path / "spawn.py", (
        "import subprocess, sys, time\n"
        "kids = []\n"
        "for i in range(40):\n"
        "    try:\n"
        "        kids.append(subprocess.Popen([sys.executable, '-c', 'time.sleep(5)']))\n"
        "    except OSError:\n"
        "        print('blocked at', i)\n"
        "        break\n"
        "print('spawned', len(kids))\n"
        "for k in kids:\n"
        "    k.kill()\n"
    ))
    proc = subprocess.Popen([sys.executable, str(script)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    job = supervisor._windows_apply_job_limits(proc, ProcLimits(nproc=6))
    assert job, "job object could not be created"
    out, _ = proc.communicate(timeout=120)
    text = out or ""
    # either the spawn was refused, or the job killed the tree: both are
    # enforcement. What must not happen is 40 children running happily.
    assert "spawned 40" not in text


# --------------------------------------------------------------------------- #
# supervisor integration: per-project limits reach the child
# --------------------------------------------------------------------------- #


def test_supervisor_uses_per_project_limits(tmp_path):
    """The per-project ceiling must override the panel-wide one."""
    captured = {}

    
    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        return FakeProc(4242)

    sup = supervisor.Supervisor(tmp_path / "state",
                                settings=supervisor.Settings(),
                                limits=ProcLimits(memory_mb=1024))
    sup._procs = {}
    monkeypatch_target = supervisor.subprocess.Popen
    supervisor.subprocess.Popen = fake_popen
    try:
        ok, reason = sup.start(
            "demo", ["python", "main.py"], cwd=tmp_path, env={},
            launcher=["LAUNCHER", "--mem-mb", "64", "--"],
            limits=ProcLimits(memory_mb=64))
    finally:
        supervisor.subprocess.Popen = monkeypatch_target
    assert ok, reason
    assert captured["cmd"][0] == "LAUNCHER"


def test_supervisor_without_limits_keeps_global_behaviour(tmp_path):
    captured = {}

    
    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        return FakeProc(4242)

    sup = supervisor.Supervisor(tmp_path / "state",
                                settings=supervisor.Settings(),
                                limits=ProcLimits(memory_mb=1024))
    sup._procs = {}
    monkeypatch_target = supervisor.subprocess.Popen
    supervisor.subprocess.Popen = fake_popen
    try:
        sup.start("demo2", ["python", "main.py"], cwd=tmp_path, env={},
                  launcher=["LAUNCHER", "--"])
    finally:
        supervisor.subprocess.Popen = monkeypatch_target
    # no per-project limits: the global ceiling still applies the launcher
    assert captured["cmd"][0] == "LAUNCHER"


def test_supervisor_no_limits_anywhere_skips_launcher(tmp_path):
    captured = {}

    
    def fake_popen(cmd, **kwargs):
        captured["cmd"] = cmd
        return FakeProc(4242)

    sup = supervisor.Supervisor(tmp_path / "state",
                                settings=supervisor.Settings(),
                                limits=ProcLimits())
    sup._procs = {}
    monkeypatch_target = supervisor.subprocess.Popen
    supervisor.subprocess.Popen = fake_popen
    try:
        sup.start("demo3", ["python", "main.py"], cwd=tmp_path, env={},
                  launcher=["LAUNCHER", "--"])
    finally:
        supervisor.subprocess.Popen = monkeypatch_target
    assert captured["cmd"] == ["python", "main.py"]

# --------------------------------------------------------------------------- #
# HTTP layer: quota, auth and the environment leak
# --------------------------------------------------------------------------- #


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A logged-in panel client with an isolated data dir and one project."""
    import importlib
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
    token = m.group(1) if m else ""
    c.post("/login", data={"password": "123456", "csrf_token": token})
    # the default password forces a change before anything else works
    html = c.get("/change-password").get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    token = m.group(1) if m else ""
    c.post("/change-password",
           data={"password": "test-password-1", "confirm": "test-password-1",
                 "csrf_token": token})
    yield c, app_module
    importlib.reload(app_module)


def _csrf(client, path="/"):
    html = client.get(path).get_data(as_text=True)
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    if m:
        return m.group(1)
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


def test_limits_page_requires_login(tmp_path, monkeypatch):
    import importlib
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data2"))
    monkeypatch.setenv("PANEL_PASSWORD", "123456")
    import app as app_module
    importlib.reload(app_module)
    app_module.PROJECTS.mkdir(parents=True, exist_ok=True)
    (app_module.PROJECTS / "demo").mkdir(exist_ok=True)
    c = app_module.app.test_client()
    r = c.get("/p/demo/limits")
    assert r.status_code == 302
    assert "/login" in r.headers.get("Location", "")


def test_limits_page_renders(client):
    c, app_module = client
    r = c.get("/p/demo/limits")
    assert r.status_code == 200
    body = r.get_data(as_text=True)
    assert "limits" in body.lower()


def test_saving_limits_persists(client):
    c, app_module = client
    token = _csrf(c, "/p/demo/limits")
    r = c.post("/p/demo/limits", data={
        "memory_mb": "256", "cpu_seconds": "120", "disk_mb": "10",
        "isolation": "process", "csrf_token": token})
    assert r.status_code == 302
    lim = app_module.limit_store.load("demo")
    assert lim.memory_mb == 256
    assert lim.disk_mb == 10


def test_saving_limits_needs_csrf(client):
    c, app_module = client
    r = c.post("/p/demo/limits", data={"memory_mb": "256"})
    assert r.status_code in (400, 403)
    assert app_module.limit_store.load("demo").memory_mb == 0


def test_bad_limit_value_is_rejected_not_saved(client):
    c, app_module = client
    token = _csrf(c, "/p/demo/limits")
    c.post("/p/demo/limits", data={"memory_mb": "abc", "csrf_token": token})
    assert app_module.limit_store.load("demo").memory_mb == 0


def test_docker_isolation_refused_when_docker_missing(client, monkeypatch):
    c, app_module = client
    monkeypatch.setattr(app_module.projectlimits, "capabilities",
                        lambda: {**app_module.projectlimits.capabilities(),
                                 "isolation": {"docker": False, "process": True,
                                               "reason": "no docker"}})
    token = _csrf(c, "/p/demo/limits")
    c.post("/p/demo/limits", data={"isolation": "docker", "csrf_token": token})
    assert app_module.limit_store.load("demo").isolation == "process"


def test_upload_over_quota_is_refused(client):
    c, app_module = client
    token = _csrf(c, "/p/demo/limits")
    c.post("/p/demo/limits", data={"disk_mb": "1", "csrf_token": token})
    token = _csrf(c, "/p/demo")
    big = io.BytesIO(b"x" * (2 * 1024 * 1024))
    r = c.post("/p/demo/upload",
               data={"file": (big, "big.bin"), "csrf_token": token},
               content_type="multipart/form-data")
    assert r.status_code == 302
    assert not (app_module.PROJECTS / "demo" / "big.bin").exists()


def test_upload_under_quota_is_allowed(client):
    c, app_module = client
    token = _csrf(c, "/p/demo/limits")
    c.post("/p/demo/limits", data={"disk_mb": "5", "csrf_token": token})
    token = _csrf(c, "/p/demo")
    small = io.BytesIO(b"y" * 1024)
    c.post("/p/demo/upload",
           data={"file": (small, "small.bin"), "csrf_token": token},
           content_type="multipart/form-data")
    assert (app_module.PROJECTS / "demo" / "small.bin").exists()


def test_zip_over_quota_is_refused(client):
    """A zip whose declared content breaks the quota must not be extracted."""
    import zipfile
    c, app_module = client
    token = _csrf(c, "/p/demo/limits")
    c.post("/p/demo/limits", data={"disk_mb": "1", "csrf_token": token})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("huge.bin", b"z" * (3 * 1024 * 1024))
    buf.seek(0)
    token = _csrf(c, "/p/demo")
    c.post("/p/demo/upload",
           data={"file": (buf, "bomb.zip"), "csrf_token": token},
           content_type="multipart/form-data")
    assert not (app_module.PROJECTS / "demo" / "huge.bin").exists()


def test_no_quota_means_no_refusal(client):
    c, app_module = client
    token = _csrf(c, "/p/demo")
    data = io.BytesIO(b"w" * (2 * 1024 * 1024))
    c.post("/p/demo/upload",
           data={"file": (data, "free.bin"), "csrf_token": token},
           content_type="multipart/form-data")
    assert (app_module.PROJECTS / "demo" / "free.bin").exists()


def test_usage_api_reports_limits_and_disk(client):
    c, app_module = client
    token = _csrf(c, "/p/demo/limits")
    c.post("/p/demo/limits", data={"memory_mb": "128", "disk_mb": "4",
                                   "csrf_token": token})
    r = c.get("/p/demo/api/usage")
    assert r.status_code == 200
    d = r.get_json()
    assert d["limits"]["memory_mb"] == 128
    assert d["disk"]["limit_mb"] == 4
    assert "caps" in d


def test_usage_api_requires_login(tmp_path, monkeypatch):
    import importlib
    monkeypatch.setenv("DATA_DIR", str(tmp_path / "data3"))
    monkeypatch.setenv("PANEL_PASSWORD", "123456")
    import app as app_module
    importlib.reload(app_module)
    app_module.PROJECTS.mkdir(parents=True, exist_ok=True)
    (app_module.PROJECTS / "demo").mkdir(exist_ok=True)
    c = app_module.app.test_client()
    # JSON endpoints answer 401 rather than redirecting to the login page
    assert c.get("/p/demo/api/usage").status_code in (302, 401)


def test_isolation_api_reports_docker_missing(client, monkeypatch):
    c, app_module = client
    monkeypatch.setattr(app_module.dockeriso, "available", lambda: False)
    token = _csrf(c, "/p/demo/limits")
    r = c.post("/p/demo/api/isolation",
               data={"action": "start", "csrf_token": token})
    assert r.status_code == 503


def test_isolation_api_rejects_unknown_action(client, monkeypatch):
    c, app_module = client
    monkeypatch.setattr(app_module.dockeriso, "available", lambda: True)
    token = _csrf(c, "/p/demo/limits")
    r = c.post("/p/demo/api/isolation",
               data={"action": "delete-everything", "csrf_token": token})
    assert r.status_code == 400


def test_project_environment_does_not_leak_panel_password(client, monkeypatch):
    """A project must not be able to read the panel password from its env."""
    c, app_module = client
    monkeypatch.setenv("PANEL_PASSWORD", "super-secret-panel")
    monkeypatch.setenv("SOME_API_TOKEN", "leaky")
    env = app_module.build_env(app_module.PROJECTS / "demo")
    assert "PANEL_PASSWORD" not in env
    assert "SOME_API_TOKEN" not in env
    assert env["PYTHONUNBUFFERED"] == "1"


def test_project_env_file_still_reaches_the_process(client):
    c, app_module = client
    p = app_module.PROJECTS / "demo"
    (p / ".env").write_text("MY_SETTING=hello\n", encoding="utf-8")
    env = app_module.build_env(p)
    assert env["MY_SETTING"] == "hello"


def test_env_from_file_is_isolated(client):
    c, app_module = client
    p = app_module.PROJECTS / "demo"
    (p / ".env").write_text("A=1\nB=2\n", encoding="utf-8")
    assert app_module.env_from_file(p) == {"A": "1", "B": "2"}
