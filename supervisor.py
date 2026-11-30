"""
Process supervisor for AroPyHost.

Replaces the in-memory `processes = {}` dict with a supervisor that:

  * keeps a durable record of every managed process (pid, start time, entry,
    state) under DATA_DIR/.runtime/, so a panel restart can re-adopt a
    process that is still running instead of losing track of it;
  * refuses to start a project that is already running, so a double click
    cannot produce two copies of the same bot;
  * stops processes gracefully (SIGTERM, then SIGKILL after a timeout) and
    kills the whole process group, so child processes do not survive;
  * applies real OS-level resource limits: rlimits via runtime_launcher.py
    on POSIX, and a Job Object on Windows;
  * restarts a crashed process with exponential backoff and a crash-loop
    breaker, instead of restarting forever;
  * shuts everything down cleanly when the panel itself stops.

The supervisor is the only thing that touches processes; app.py asks it.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import codecs
import queue
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path

IS_WINDOWS = os.name == "nt"

# --------------------------------------------------------------------------- #
# tunables (all overridable by environment)
# --------------------------------------------------------------------------- #


def _env_int(name: str, default: int) -> int:
    try:
        raw = os.environ.get(name, "")
        return int(raw) if str(raw).strip() else default
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        raw = os.environ.get(name, "")
        return float(raw) if str(raw).strip() else default
    except (TypeError, ValueError):
        return default


@dataclass
class Limits:
    """Resource ceilings applied to a project process."""
    memory_mb: int = 0          # 0 = unlimited
    cpu_seconds: int = 0        # total CPU time before SIGXCPU
    nofile: int = 0             # open file descriptors
    nproc: int = 0              # processes/threads for the user

    @classmethod
    def from_env(cls) -> "Limits":
        return cls(
            memory_mb=_env_int("PROJECT_MEMORY_MB", 0),
            cpu_seconds=_env_int("PROJECT_CPU_SECONDS", 0),
            nofile=_env_int("PROJECT_NOFILE", 0),
            nproc=_env_int("PROJECT_NPROC", 0),
        )

    @property
    def any(self) -> bool:
        return bool(self.memory_mb or self.cpu_seconds or self.nofile or self.nproc)


@dataclass
class Settings:
    stop_timeout: float = 10.0        # SIGTERM grace before SIGKILL
    restart_backoff: float = 2.0      # first restart delay
    restart_backoff_max: float = 60.0
    restart_window: float = 300.0     # crash-loop window
    restart_max_in_window: int = 5    # give up after this many crashes
    adopt_grace: float = 3.0          # how long to wait for a re-adopted pid

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            stop_timeout=_env_float("PROJECT_STOP_TIMEOUT", 10.0),
            restart_backoff=_env_float("PROJECT_RESTART_BACKOFF", 2.0),
            restart_backoff_max=_env_float("PROJECT_RESTART_BACKOFF_MAX", 60.0),
            restart_window=_env_float("PROJECT_RESTART_WINDOW", 300.0),
            restart_max_in_window=_env_int("PROJECT_RESTART_MAX", 5),
        )


# --------------------------------------------------------------------------- #
# process liveness
# --------------------------------------------------------------------------- #


def pid_alive(pid: int) -> bool:
    """True when a pid exists and is not a zombie."""
    if not pid or pid <= 0:
        return False
    if IS_WINDOWS:
        return _windows_pid_alive(pid)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True          # exists, owned by someone else
    except OSError:
        return False
    # a zombie still answers kill(0); check its state
    try:
        with open("/proc/%d/stat" % pid, "r") as fh:
            state = fh.read().rsplit(")", 1)[1].split()[0]
        return state != "Z"
    except (OSError, IndexError):
        return True


def _windows_pid_alive(pid: int) -> bool:
    try:
        import ctypes
        from ctypes import wintypes
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return False
            return code.value == STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return False


def process_start_time(pid: int):
    """Creation time of a pid, used to detect pid reuse.

    Compared as an opaque value: two readings of the same process match, two
    different processes do not. Returns None when it cannot be determined.
    """
    if IS_WINDOWS:
        return _windows_start_time(pid)
    try:
        with open("/proc/%d/stat" % pid, "r") as fh:
            fields = fh.read().rsplit(")", 1)[1].split()
        # field 22 overall == index 19 after the comm split
        return int(fields[19])
    except (OSError, IndexError, ValueError):
        return None


def _windows_start_time(pid: int):
    """Windows creation time, via psutil when present, else GetProcessTimes."""
    try:
        import psutil
        return int(psutil.Process(pid).create_time() * 1000)
    except Exception:
        pass
    try:
        import ctypes
        from ctypes import wintypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return None
        try:
            created = wintypes.FILETIME()
            exited = wintypes.FILETIME()
            kernel = wintypes.FILETIME()
            user = wintypes.FILETIME()
            ok = kernel32.GetProcessTimes(
                handle, ctypes.byref(created), ctypes.byref(exited),
                ctypes.byref(kernel), ctypes.byref(user))
            if not ok:
                return None
            return (created.dwHighDateTime << 32) | created.dwLowDateTime
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Windows Job Object: real memory/process limits without rlimits
# --------------------------------------------------------------------------- #

_JOB_HANDLE = None


def _windows_apply_job_limits(proc, limits: Limits):
    """Put the child in a Job Object with memory and process limits.

    A Job Object is the Windows equivalent of cgroups/rlimits: the kernel
    enforces the cap and kills the whole job when it is exceeded.
    """
    global _JOB_HANDLE
    if not IS_WINDOWS or not limits.any:
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32

        JobObjectExtendedLimitInformation = 9
        JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
        JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [("ReadOperationCount", ctypes.c_ulonglong),
                        ("WriteOperationCount", ctypes.c_ulonglong),
                        ("OtherOperationCount", ctypes.c_ulonglong),
                        ("ReadTransferCount", ctypes.c_ulonglong),
                        ("WriteTransferCount", ctypes.c_ulonglong),
                        ("OtherTransferCount", ctypes.c_ulonglong)]

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                        ("PerJobUserTimeLimit", ctypes.c_longlong),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                        ("IoInfo", IO_COUNTERS),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None

        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

        if limits.memory_mb:
            cap = limits.memory_mb * 1024 * 1024
            info.ProcessMemoryLimit = cap
            info.JobMemoryLimit = cap
            flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY
        if limits.nproc:
            info.BasicLimitInformation.ActiveProcessLimit = limits.nproc
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS

        info.BasicLimitInformation.LimitFlags = flags

        kernel32.SetInformationJobObject(
            job, JobObjectExtendedLimitInformation,
            ctypes.byref(info), ctypes.sizeof(info))

        handle = int(proc._handle)  # subprocess keeps the process handle
        if not kernel32.AssignProcessToJobObject(job, handle):
            kernel32.CloseHandle(job)
            return None

        _JOB_HANDLE = job
        return job
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# durable state
# --------------------------------------------------------------------------- #


@dataclass
class ProcState:
    """What we know about one project's process. Survives a panel restart."""
    name: str
    pid: int = 0
    entry: str = ""
    started_at: float = 0.0
    state: str = "stopped"          # running | stopped | crashed | starting
    restarts: int = 0
    crash_times: list = field(default_factory=list)
    last_exit: int | None = None
    start_ticks: int | None = None  # /proc start time, guards against pid reuse
    generation: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_json(self) -> str:
        return json.dumps(asdict(self))

    @classmethod
    def from_json(cls, raw: str) -> "ProcState | None":
        try:
            data = json.loads(raw)
            known = {f for f in cls.__dataclass_fields__}
            return cls(**{k: v for k, v in data.items() if k in known})
        except Exception:
            return None


class StateStore:
    """One small JSON file per project, written atomically."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, name: str) -> Path:
        safe = "".join(c for c in name if c.isalnum() or c in "-_")[:80] or "project"
        return self.root / (safe + ".json")

    def save(self, st: ProcState) -> None:
        path = self._path(st.name)
        tmp = path.with_suffix(".tmp")
        try:
            tmp.write_text(st.to_json(), encoding="utf-8")
            os.replace(tmp, path)
        except OSError:
            pass

    def load(self, name: str) -> ProcState | None:
        try:
            return ProcState.from_json(self._path(name).read_text(encoding="utf-8"))
        except OSError:
            return None

    def delete(self, name: str) -> None:
        try:
            self._path(name).unlink(missing_ok=True)
        except OSError:
            pass

    def all(self) -> list[ProcState]:
        out = []
        for f in sorted(self.root.glob("*.json")):
            try:
                st = ProcState.from_json(f.read_text(encoding="utf-8"))
            except OSError:
                continue
            if st:
                out.append(st)
        return out


# --------------------------------------------------------------------------- #
# the supervisor
# --------------------------------------------------------------------------- #


class Supervisor:
    """Owns every managed project process."""

    def __init__(self, state_dir: Path, *, settings: Settings | None = None,
                 limits: Limits | None = None):
        self.settings = settings or Settings.from_env()
        self.limits = limits or Limits.from_env()
        self.store = StateStore(state_dir)
        self._procs: dict[str, subprocess.Popen] = {}
        self._states: dict[str, ProcState] = {}
        self._locks: dict[str, threading.RLock] = {}
        self._meta_lock = threading.Lock()
        self._shutting_down = False
        self._readers: dict[str, threading.Thread] = {}
        # hooks the app fills in: log write, and "process exited" notification
        self.on_output = None      # callable(name, text)
        self.on_exit = None        # callable(name, exit_code, state)
        self.on_state = None       # callable(name, state)

    # -- locking ----------------------------------------------------------
    def _lock(self, name: str) -> threading.RLock:
        with self._meta_lock:
            lock = self._locks.get(name)
            if lock is None:
                lock = threading.RLock()
                self._locks[name] = lock
            return lock

    # -- state ------------------------------------------------------------
    def state(self, name: str) -> ProcState:
        with self._meta_lock:
            st = self._states.get(name)
            if st is None:
                st = self.store.load(name) or ProcState(name=name)
                self._states[name] = st
            return st

    def _publish(self, st: ProcState) -> None:
        with self._meta_lock:
            self._states[st.name] = st
        self.store.save(st)
        if self.on_state:
            try:
                self.on_state(st.name, st.state)
            except Exception:
                pass

    # -- queries ----------------------------------------------------------
    def is_running(self, name: str) -> bool:
        proc = self._procs.get(name)
        if proc is not None and proc.poll() is None:
            return True
        st = self.state(name)
        if st.pid and st.state == "running" and pid_alive(st.pid):
            # adopted process we do not hold a Popen for
            return True
        return False

    def status(self, name: str) -> str:
        return "running" if self.is_running(name) else "stopped"

    def pid_of(self, name: str) -> int:
        proc = self._procs.get(name)
        if proc is not None and proc.poll() is None:
            return proc.pid
        st = self.state(name)
        return st.pid if st.pid and pid_alive(st.pid) else 0

    # -- start ------------------------------------------------------------
    def start(self, name: str, argv: list[str], *, cwd: Path, env: dict,
              entry: str = "", launcher: list[str] | None = None,
              limits: "Limits | None" = None) -> tuple[bool, str]:
        """Start a project process. Returns (ok, reason).

        reason is one of: started | already_running | shutting_down | spawn_failed

        `limits` overrides the panel-wide ceiling for this one project; when
        it is None the phase-2 behaviour (one global ceiling) is unchanged.
        """
        effective = limits if limits is not None else self.limits
        with self._lock(name):
            if self._shutting_down:
                return False, "shutting_down"
            if self.is_running(name):
                return False, "already_running"

            cmd = list(argv)
            if launcher and effective.any:
                cmd = list(launcher) + cmd

            kwargs = {}
            if IS_WINDOWS:
                # own process group so we can kill the whole tree
                kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                kwargs["start_new_session"] = True

            try:
                proc = subprocess.Popen(
                    cmd, cwd=str(cwd), env=env,
                    # a real stdin pipe: without this the child inherits the
                    # panel's own stdin, which nobody can write to, so any
                    # program that asks a question hangs or gets EOF
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, bufsize=1, encoding="utf-8", errors="replace",
                    **kwargs)
            except (OSError, ValueError) as exc:
                st = self.state(name)
                st.state = "stopped"
                st.last_exit = None
                self._publish(st)
                return False, "spawn_failed: %s" % exc

            if IS_WINDOWS:
                _windows_apply_job_limits(proc, effective)

            st = self.state(name)
            st.pid = proc.pid
            st.entry = entry
            st.started_at = time.time()
            st.state = "running"
            st.last_exit = None
            st.start_ticks = process_start_time(proc.pid)
            st.generation = uuid.uuid4().hex[:12]
            self._procs[name] = proc
            self._publish(st)

            reader = threading.Thread(
                target=self._read_output, args=(name, proc, st.generation),
                daemon=True, name="reader-%s" % name)
            self._readers[name] = reader
            reader.start()
            return True, "started"

    def _read_output(self, name: str, proc, generation: str) -> None:
        """Pump stdout into the log until the pipe closes.

        Two threads, on purpose, and the reason is the bug this replaced.

        A single `readline()` loop cannot show a prompt. `readline()` does not
        return until it sees a newline, so a program that prints "Password: "
        and then waits shows nothing at all: the question sits in the pipe and
        the user never learns the program is asking. That is why the console
        looked dead while a bot was waiting for a code.

        So one pump thread does the blocking read with `read1`, which returns
        whatever has arrived instead of waiting for a full buffer, and hands
        chunks to a queue. This thread drains the queue with a timeout, which
        lets it notice a stop request even while the child is silent, and
        never abandons a read in flight. Abandoning reads is what loses
        output: a thread left blocked on the pipe swallows the next chunk when
        it finally returns.
        """
        stream = proc.stdout
        raw = getattr(stream, "buffer", None)
        q: "queue.Queue" = queue.Queue()
        decoder = codecs.getincrementaldecoder("utf-8")("replace")

        def pump():
            try:
                while True:
                    if raw is not None:
                        chunk = raw.read1(4096)
                    else:
                        chunk = stream.read(1)
                    if not chunk:
                        break
                    if isinstance(chunk, bytes):
                        # read1 hands over raw bytes, so the newline
                        # translation text=True would have done is ours to do
                        text = decoder.decode(chunk).replace("\r\n", "\n")
                    else:
                        text = chunk
                    if text:
                        q.put(text)
            except (ValueError, OSError):
                pass
            finally:
                try:
                    tail = decoder.decode(b"", True)
                except Exception:
                    tail = ""
                if tail:
                    q.put(tail)
                q.put(None)

        pump_thread = threading.Thread(target=pump, daemon=True,
                                       name="pump-%s" % name)
        pump_thread.start()

        try:
            while True:
                try:
                    chunk = q.get(timeout=0.2)
                except queue.Empty:
                    if self._shutting_down:
                        break
                    if proc.poll() is not None:
                        # the child is gone; give the pump a moment to flush
                        try:
                            chunk = q.get(timeout=1.0)
                        except queue.Empty:
                            break
                        if chunk is None:
                            break
                        self._emit(name, chunk)
                        continue
                    continue
                if chunk is None:
                    break
                self._emit(name, chunk)
        except (ValueError, OSError):
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass
            # wait for the exit code, then let the app react
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                code = None
            self._handle_exit(name, code, generation)

    def _emit(self, name: str, chunk: str) -> None:
        if not chunk or not self.on_output:
            return
        try:
            self.on_output(name, chunk)
        except Exception:
            pass

    def _handle_exit(self, name: str, code, generation: str) -> None:
        with self._lock(name):
            st = self.state(name)
            if st.generation != generation:
                return          # a newer process already replaced this one
            if self._shutting_down:
                st.state = "stopped"
                st.pid = 0
                self._publish(st)
                return
            st.last_exit = code
            st.pid = 0
            st.state = "crashed" if code not in (0, None) else "stopped"
            self._procs.pop(name, None)
            self._publish(st)
        if self.on_exit:
            try:
                self.on_exit(name, code, st.state)
            except Exception:
                pass

    # -- input ------------------------------------------------------------
    def send_input(self, name: str, line: str, *, generation: str = "",
                   max_bytes: int = 8192) -> tuple[bool, str]:
        """Write one line to the stdin of this project's process.

        Returns (ok, reason). reason is one of:
            sent | not_running | stale_generation | stdin_closed | write_failed

        `generation` is the process generation the caller believes it is
        talking to. A restart mints a new generation, so a line typed for the
        old process is refused instead of being delivered to the new one.
        That is the guard against "input went to the wrong process".
        """
        if line is None:
            line = ""
        # a line, never a script: no newline smuggling, no null bytes
        line = line.replace("\r\n", "\n").replace("\r", "\n")
        if "\n" in line:
            return False, "write_failed: a single line per send"
        if "\x00" in line:
            return False, "write_failed: null byte"
        if len(line.encode("utf-8", "replace")) > max_bytes:
            return False, "write_failed: line too long"

        with self._lock(name):
            proc = self._procs.get(name)
            st = self.state(name)
            if proc is None or proc.poll() is not None or st.state != "running":
                return False, "not_running"
            if generation and st.generation != generation:
                return False, "stale_generation"
            stream = getattr(proc, "stdin", None)
            if stream is None or getattr(stream, "closed", True):
                return False, "stdin_closed"
            try:
                stream.write(line + "\n")
                stream.flush()
            except (ValueError, OSError) as exc:
                return False, "write_failed: %s" % exc
            return True, "sent"

    def stdin_available(self, name: str) -> bool:
        """True when a line could be delivered right now."""
        with self._lock(name):
            proc = self._procs.get(name)
            if proc is None or proc.poll() is not None:
                return False
            stream = getattr(proc, "stdin", None)
            return stream is not None and not getattr(stream, "closed", True)

    # -- stop -------------------------------------------------------------
    def stop(self, name: str, *, timeout: float | None = None) -> bool:
        """Graceful stop: terminate the group, escalate to kill. True if stopped."""
        timeout = self.settings.stop_timeout if timeout is None else timeout
        with self._lock(name):
            proc = self._procs.get(name)
            st = self.state(name)
            owned = proc is not None and proc.poll() is None
            pid = proc.pid if owned else (
                st.pid if st.pid and pid_alive(st.pid) else 0)

            if not pid:
                st.pid = 0
                if st.state == "running":
                    st.state = "stopped"
                    self._publish(st)
                self._procs.pop(name, None)
                return True

            # A pid we did not spawn ourselves (re-adopted from a previous
            # panel) must be verified before we signal it: after a reboot the
            # pid may belong to an unrelated process.
            if not owned and st.start_ticks is not None:
                current = process_start_time(pid)
                if current is not None and current != st.start_ticks:
                    st.pid = 0
                    st.state = "stopped"
                    self._publish(st)
                    return True

            # mark so the reader's exit handler does not call it a crash
            st.state = "stopped"
            st.generation = uuid.uuid4().hex[:12]
            self._publish(st)

            self._signal_tree(pid, proc, hard=False)
            if not self._wait_gone(pid, proc, timeout):
                self._signal_tree(pid, proc, hard=True)
                self._wait_gone(pid, proc, 5.0)

            self._procs.pop(name, None)
            st.pid = 0
            st.state = "stopped"
            self._publish(st)
            return not pid_alive(pid)

    def _signal_tree(self, pid: int, proc, *, hard: bool) -> None:
        if IS_WINDOWS:
            self._windows_kill_tree(pid, hard=hard)
            return
        try:
            sig = signal.SIGKILL if hard else signal.SIGTERM
            os.killpg(os.getpgid(pid), sig)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                if proc is not None:
                    proc.kill() if hard else proc.terminate()
                else:
                    os.kill(pid, signal.SIGKILL if hard else signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                pass

    def _windows_kill_tree(self, pid: int, *, hard: bool) -> None:
        """taskkill /T kills the tree; /F is the hard variant."""
        try:
            cmd = ["taskkill", "/PID", str(pid), "/T"]
            if hard:
                cmd.append("/F")
            subprocess.run(cmd, capture_output=True, timeout=15,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.SubprocessError):
            pass

    def _wait_gone(self, pid: int, proc, timeout: float) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if proc is not None:
                if proc.poll() is not None:
                    return True
            elif not pid_alive(pid):
                return True
            if not pid_alive(pid):
                return True
            time.sleep(0.1)
        return not pid_alive(pid)

    # -- restart ----------------------------------------------------------
    def restart(self, name: str, argv: list[str], *, cwd: Path, env: dict,
                entry: str = "", launcher: list[str] | None = None,
                pause: float = 0.4,
                limits: "Limits | None" = None) -> tuple[bool, str]:
        self.stop(name)
        if pause:
            time.sleep(pause)
        return self.start(name, argv, cwd=cwd, env=env, entry=entry,
                          launcher=launcher, limits=limits)

    def allow_restart(self, name: str) -> tuple[bool, float]:
        """Crash-loop breaker. Returns (allowed, delay_seconds)."""
        with self._lock(name):
            st = self.state(name)
            now = time.time()
            st.crash_times = [t for t in st.crash_times
                              if now - t <= self.settings.restart_window]
            if len(st.crash_times) >= self.settings.restart_max_in_window:
                return False, 0.0
            st.crash_times.append(now)
            st.restarts += 1
            self._publish(st)
            delay = min(
                self.settings.restart_backoff * (2 ** max(0, len(st.crash_times) - 1)),
                self.settings.restart_backoff_max)
            return True, delay

    # -- re-adoption after a panel restart --------------------------------
    def adopt(self, name: str, st: ProcState) -> bool:
        """Take ownership of a process that outlived the previous panel."""
        if not st.pid or not pid_alive(st.pid):
            st.pid = 0
            st.state = "stopped"
            self._publish(st)
            return False
        # guard against pid reuse: the start time must match what we recorded
        if st.start_ticks is not None:
            current = process_start_time(st.pid)
            if current is not None and current != st.start_ticks:
                st.pid = 0
                st.state = "stopped"
                self._publish(st)
                return False
        with self._meta_lock:
            self._states[name] = st
        st.state = "running"
        self._publish(st)
        return True

    def recover(self) -> list[str]:
        """Re-adopt every recorded process that is still alive."""
        adopted = []
        for st in self.store.all():
            if st.pid and pid_alive(st.pid):
                if self.adopt(st.name, st):
                    adopted.append(st.name)
            elif st.state in ("running", "crashed"):
                st.pid = 0
                st.state = "stopped"
                self._publish(st)
        return adopted

    # -- shutdown ---------------------------------------------------------
    def shutdown(self, *, timeout: float | None = None, final: bool = False) -> None:
        """Stop every managed process.

        `final=True` is the real teardown (panel exiting): it also latches the
        supervisor so nothing can be started afterwards. A plain shutdown
        stops everything but leaves the supervisor usable, which is what a
        graceful reload or an admin "stop all" needs.
        """
        if final:
            self._shutting_down = True
        names = set(self._procs) | {st.name for st in self.store.all() if st.pid}
        for name in sorted(names):
            try:
                self.stop(name, timeout=timeout)
            except Exception:
                pass
        # never leave a stale pid behind: a later panel must not trust it
        for st in self.store.all():
            if not st.pid:
                continue
            st.pid = 0
            st.state = "stopped"
            self._publish(st)
        if not final:
            self._shutting_down = False

    def resume(self) -> None:
        """Clear the shutting-down latch (used after a non-final shutdown)."""
        self._shutting_down = False

    @property
    def shutting_down(self) -> bool:
        return self._shutting_down

    def describe(self) -> list[dict]:
        """Small snapshot for the API."""
        out = []
        for st in self.store.all():
            out.append({
                "name": st.name,
                "pid": self.pid_of(st.name),
                "state": self.status(st.name),
                "entry": st.entry,
                "restarts": st.restarts,
                "started_at": st.started_at,
                "last_exit": st.last_exit,
            })
        return out
